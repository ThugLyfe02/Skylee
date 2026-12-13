#!/usr/bin/env python3
"""Offline threshold-vault client. Private keys and shares never enter gateway APIs."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from skylee.sovereign.threshold_vault import (MAX_PACKAGE, MAX_PAYLOAD, CryptoError, canonical, public_key,
    recover_payload, release_share, seal_payload, un64, verify_package, verify_release)


def read_bytes(path: str, maximum: int, private: bool = False) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise CryptoError('Input must be a bounded regular file')
        if private and os.name == 'posix' and (info.st_mode & 0o077 or info.st_uid != os.getuid()):
            raise CryptoError('Private inputs must be owned by this user and mode 0600 or stricter')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            result = stream.read(maximum + 1)
        if len(result) > maximum:
            raise CryptoError('Input exceeds size limit')
        return result
    finally:
        os.close(fd)


def read_json(path: str, maximum: int = MAX_PACKAGE, private: bool = False) -> object:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise CryptoError('Duplicate JSON key')
            result[key] = value
        return result
    def constant(_):
        raise CryptoError('Non-finite JSON number')
    return json.loads(read_bytes(path, maximum, private=private), object_pairs_hook=pairs, parse_constant=constant)


def write_new(path: str, content: bytes) -> dict:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(content)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    return {'file': path, 'bytes': len(content), 'sha256': hashlib.sha256(content).hexdigest()}


def password(path: str) -> bytes:
    result = read_bytes(path, 1024, private=True).rstrip(b'\r\n')
    if not 16 <= len(result) <= 1024:
        raise CryptoError('Private-key passphrase must be 16..1024 bytes')
    return result


def load_key(path: str, password_file: str, key_type: type):
    key = serialization.load_pem_private_key(read_bytes(path, 16384, private=True), password=password(password_file))
    if not isinstance(key, key_type):
        raise CryptoError('Unexpected private-key algorithm')
    return key


def load_public(path: str) -> str:
    value = read_json(path, 4096)
    if not isinstance(value, dict) or 'public_key' not in value:
        raise CryptoError('Public-key file must contain public_key')
    un64(value['public_key'], size=32)
    return value['public_key']


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    keygen = commands.add_parser('keygen', help='Create a password-encrypted client private key and public-key file')
    keygen.add_argument('--kind', choices=['ed25519', 'x25519'], required=True)
    keygen.add_argument('--password-file', required=True)
    keygen.add_argument('--private-out', required=True)
    keygen.add_argument('--public-out', required=True)
    seal = commands.add_parser('seal', help='Encrypt payload and distinct recipient share envelopes locally')
    for name in ('input', 'tenant', 'owner', 'recipients', 'policy', 'owner-key', 'password-file', 'output'):
        seal.add_argument('--' + name, required=True)
    seal.add_argument('--threshold', type=int, required=True)
    for command in ('inspect', 'release-share', 'recover'):
        item = commands.add_parser(command)
        item.add_argument('--package', required=True)
        item.add_argument('--trusted-owner-key', required=True, help='Independently pinned public-key JSON file')
        if command != 'inspect':
            item.add_argument('--certificate', required=True)
            item.add_argument('--trusted-release-key', required=True, help='Independently pinned platform policy-receipt key')
            item.add_argument('--password-file', required=True)
            item.add_argument('--output', required=True)
            item.add_argument('--expected-revision', type=int, required=True, help='Revision from authenticated threshold status')
        if command == 'release-share':
            item.add_argument('--recipient', type=UUID, required=True)
            item.add_argument('--encryption-key', required=True)
            item.add_argument('--signing-key', required=True)
        if command == 'recover':
            item.add_argument('--recovery-key', required=True)
            item.add_argument('--shares', nargs='+', required=True)
    args = parser.parse_args(argv)
    if args.command == 'keygen':
        key = Ed25519PrivateKey.generate() if args.kind == 'ed25519' else X25519PrivateKey.generate()
        if Path(args.public_out).exists() or Path(args.private_out).exists():
            raise CryptoError('Key output already exists')
        encrypted = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password(args.password_file)))
        private_result = write_new(args.private_out, encrypted)
        public_result = write_new(args.public_out, canonical({'algorithm': args.kind, 'public_key': public_key(key)}) + b'\n')
        print(json.dumps({'private_key_file': private_result['file'], 'public_key_file': public_result['file']}))
    elif args.command == 'seal':
        key = load_key(args.owner_key, args.password_file, Ed25519PrivateKey)
        package = seal_payload(read_bytes(args.input, MAX_PAYLOAD), tenant_id=UUID(args.tenant), owner_id=UUID(args.owner),
            recipients=read_json(args.recipients, 32768), threshold=args.threshold, policy=read_json(args.policy, 8192), owner_key=key)
        print(json.dumps(write_new(args.output, canonical(package) + b'\n')))
    else:
        package = read_json(args.package)
        owner = load_public(args.trusted_owner_key)
        if args.command == 'inspect':
            vault = verify_package(package, owner)
            print(json.dumps({'signature_valid': True, 'header': vault.header.model_dump(mode='json'),
                'plaintext_recovered': False, 'expiry_is_policy_not_cryptographic_deletion': True}))
            return 0
        certificate = read_json(args.certificate, 16384)
        authority = load_public(args.trusted_release_key)
        verify_release(certificate, package, owner, authority, expected_revision=args.expected_revision)
        if args.command == 'release-share':
            result = release_share(package, certificate, trusted_owner_key=owner, trusted_release_key=authority,
                recipient_id=args.recipient, recipient_key=load_key(args.encryption_key, args.password_file, X25519PrivateKey),
                signing_key=load_key(args.signing_key, args.password_file, Ed25519PrivateKey), expected_revision=args.expected_revision)
            content = canonical(result) + b'\n'
        else:
            if not 2 <= len(args.shares) <= 16:
                raise CryptoError('Recovery requires 2..16 encrypted recipient releases')
            content = recover_payload(package, certificate, [read_json(path, 16384) for path in args.shares],
                trusted_owner_key=owner, trusted_release_key=authority,
                recovery_key=load_key(args.recovery_key, args.password_file, X25519PrivateKey), expected_revision=args.expected_revision)
        print(json.dumps(write_new(args.output, content)))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (CryptoError, ValueError, OSError) as error:
        print(json.dumps({'error': type(error).__name__, 'message': str(error)}), file=sys.stderr)
        raise SystemExit(2)
