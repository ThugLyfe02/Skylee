#!/usr/bin/env python3
"""Explicit offline CKKS cohort ceremony; the gateway receives public artifacts only."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import stat
import sys
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from skylee.sovereign.private_exchange import (MAX_CONTEXT_BYTES, create_cohort, encrypt_contribution,
    evaluate_artifacts, finalize_alert, native_worker, verify_cohort)
from skylee.sovereign.threshold_vault import CryptoError, b64, canonical, digest, public_key, un64
from threshold_vault import load_key, load_public, password, read_json, write_new


def protect_context(raw: bytes, passphrase: bytes, cohort: dict) -> dict:
    if not 1 <= len(raw) <= 524288 or len(passphrase) < 16:
        raise CryptoError('Invalid private context or passphrase')
    header = {'protocol': 'skylee.exchange.private-context.v1', 'cohort_sha256': digest(cohort),
        'key_sha256': cohort['body']['key_sha256'], 'kdf': 'scrypt-n32768-r8-p1', 'cipher': 'aes256gcm'}
    salt, nonce = os.urandom(16), os.urandom(12)
    key = Scrypt(salt=salt, length=32, n=32768, r=8, p=1).derive(passphrase)
    return {'header': header, 'salt': b64(salt), 'nonce': b64(nonce),
        'ciphertext': b64(AESGCM(key).encrypt(nonce, raw, canonical(header)))}


def unlock_context(value: dict, passphrase: bytes, cohort: dict) -> bytes:
    header = {'protocol': 'skylee.exchange.private-context.v1', 'cohort_sha256': digest(cohort),
        'key_sha256': cohort['body']['key_sha256'], 'kdf': 'scrypt-n32768-r8-p1', 'cipher': 'aes256gcm'}
    if not isinstance(value, dict) or set(value) != {'header', 'salt', 'nonce', 'ciphertext'} or value['header'] != header:
        raise CryptoError('Encrypted private context is not bound to this cohort')
    key = Scrypt(salt=un64(value['salt'], size=16), length=32, n=32768, r=8, p=1).derive(passphrase)
    try:
        return AESGCM(key).decrypt(un64(value['nonce'], size=12), un64(value['ciphertext'], maximum=524304), canonical(header))
    except InvalidTag:
        raise CryptoError('Private context password or authentication is invalid') from None


def reserve_finalization(directory: str, cohort: dict, evaluation: dict) -> dict:
    """A local accident/replay guard, not a malicious-custodian security boundary."""
    root = Path(directory)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or root.is_symlink():
        raise CryptoError('Finalization state must be a real directory')
    if os.name == 'posix' and (info.st_mode & 0o077 or info.st_uid != os.getuid()):
        raise CryptoError('Finalization state must be owned by this user and mode 0700')
    path = root / (str(UUID(cohort['body']['cohort_id'])) + '.json')
    return write_new(str(path), canonical({'cohort_sha256': digest(cohort), 'evaluation_sha256': digest(evaluation),
        'state': 'reserved-before-decryption', 'automatic_retry': False}) + b'\n')


def _public(path: str) -> str:
    value = read_json(path, 4 * ((MAX_CONTEXT_BYTES + 2) // 3) + 1024)
    if not isinstance(value, dict) or set(value) != {'public_context'}:
        raise CryptoError('Public context JSON must contain only public_context')
    return value['public_context']


def _contributions(paths: list[str]) -> list[dict]:
    if not 3 <= len(paths) <= 6:
        raise CryptoError('A cohort requires 3..6 signed contributions')
    return [read_json(path, 400000) for path in paths]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    create = commands.add_parser('create-cohort', help='Create a fresh single-custodian cohort key and signed enrollment')
    for name in ('members', 'signing-key', 'password-file', 'model-sha256', 'manifest-out', 'public-context-out', 'private-context-out'):
        create.add_argument('--' + name, required=True)
    create.add_argument('--custodian', type=UUID, required=True)
    create.add_argument('--dimensions', type=int, required=True)
    create.add_argument('--expires-at', type=int, required=True)
    create.add_argument('--threshold', type=float, default=.8)
    create.add_argument('--margin', type=float, default=.02)
    create.add_argument('--acknowledge-trusted-client-research', action='store_true', required=True)
    create.add_argument('--api-import-out', help='Optional public-only exchange.import_cohort payload')
    for command in ('contribute', 'evaluate', 'finalize', 'inspect'):
        item = commands.add_parser(command)
        item.add_argument('--cohort', required=True)
        item.add_argument('--public-context', required=True)
        item.add_argument('--trusted-custodian-key', required=True, help='Independently pinned Ed25519 public-key JSON')
        if command != 'inspect':
            item.add_argument('--output', required=True)
        if command in ('contribute', 'finalize'):
            item.add_argument('--signing-key', required=True)
            item.add_argument('--password-file', required=True)
        if command == 'contribute':
            item.add_argument('--member', type=UUID, required=True)
            item.add_argument('--embedding', required=True, help='Explicitly selected local JSON vector; never uploaded by this CLI')
            item.add_argument('--model-sha256', required=True)
            item.add_argument('--release', action='store_true', required=True)
        if command in ('evaluate', 'finalize'):
            item.add_argument('--contributions', nargs='+', required=True)
        if command == 'finalize':
            item.add_argument('--evaluation', required=True)
            item.add_argument('--private-context', required=True)
            item.add_argument('--state-directory', required=True, help='Private 0700 directory; exclusive one-shot reservation per cohort')
    args = parser.parse_args(argv)
    if args.command == 'create-cohort':
        outputs = [args.manifest_out, args.public_context_out, args.private_context_out]
        if args.api_import_out:
            outputs.append(args.api_import_out)
        if len({str(Path(path).absolute()) for path in outputs}) != len(outputs) or any(Path(path).exists() for path in outputs):
            raise CryptoError('Every output must be a distinct new file')
        key = load_key(args.signing_key, args.password_file, Ed25519PrivateKey)
        cohort, public, secret = create_cohort(members=read_json(args.members, 32768), custodian_id=args.custodian,
            signing_key=key, model_sha256=args.model_sha256, dimensions=args.dimensions, expires_at=args.expires_at,
            threshold=args.threshold, margin=args.margin, acknowledged=args.acknowledge_trusted_client_research)
        private_result = write_new(args.private_context_out, canonical(protect_context(secret, password(args.password_file), cohort)) + b'\n')
        results = [write_new(args.manifest_out, canonical(cohort) + b'\n'),
            write_new(args.public_context_out, canonical({'public_context': public}) + b'\n')]
        if args.api_import_out:
            results.append(write_new(args.api_import_out, canonical({'cohort': cohort, 'public_context': public,
                'trusted_custodian_key': public_key(key)}) + b'\n'))
        print(json.dumps({'cohort_id': cohort['body']['cohort_id'], 'public_files': results,
            'private_context_file': private_result['file'], 'network_calls': 0}))
        return 0
    cohort, public = read_json(args.cohort, 32768), _public(args.public_context)
    trusted = load_public(args.trusted_custodian_key)
    enrollment = verify_cohort(cohort, trusted, public)
    if args.command == 'inspect':
        result = asyncio.run(native_worker({'action': 'inspect', 'cohort': cohort, 'public_context': public,
            'trusted_custodian_key': trusted}))
        print(json.dumps({'cohort_id': str(enrollment.cohort_id), 'members': len(enrollment.members), **result}))
        return 0
    if Path(args.output).exists():
        raise CryptoError('Output already exists')
    if args.command == 'contribute':
        result = encrypt_contribution(cohort, public, trusted_custodian_key=trusted, member_id=args.member,
            signing_key=load_key(args.signing_key, args.password_file, Ed25519PrivateKey),
            embedding=read_json(args.embedding, 16384), model_sha256=args.model_sha256, explicit_release=args.release)
    elif args.command == 'evaluate':
        result = asyncio.run(native_worker({'action': 'evaluate', 'cohort': cohort, 'public_context': public,
            'contributions': _contributions(args.contributions), 'trusted_custodian_key': trusted}))
    else:
        contributions = _contributions(args.contributions)
        evaluation = read_json(args.evaluation, 100000)
        # Validate the prescribed computation before consuming the local one-shot
        # guard. No decryption has happened at this point.
        expected = evaluate_artifacts(cohort, public, contributions, trusted_custodian_key=trusted)
        if canonical(expected) != canonical(evaluation):
            raise CryptoError('Untrusted evaluation differs from prescribed public computation')
        key = load_key(args.signing_key, args.password_file, Ed25519PrivateKey)
        if public_key(key) != trusted:
            raise CryptoError('Finalization requires the enrolled custodian signing key')
        encoded_private = read_json(args.private_context, 750000, private=True)
        secret = unlock_context(encoded_private, password(args.password_file), cohort)
        reserve_finalization(args.state_directory, cohort, evaluation)
        result = finalize_alert(cohort, public, contributions, evaluation, trusted_custodian_key=trusted,
            secret_context=secret, signing_key=key)
    print(json.dumps(write_new(args.output, canonical(result) + b'\n')))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (CryptoError, ValueError, OSError) as error:
        print(json.dumps({'error': type(error).__name__, 'message': str(error)}), file=sys.stderr)
        raise SystemExit(2)
