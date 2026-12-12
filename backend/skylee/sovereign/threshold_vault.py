"""Client-side threshold envelope encryption and opaque gateway registration.

The gateway never reconstructs a wrapping key or accepts plaintext shares.
Expiry and liveness receipts are policy controls, not cryptographic deletion or
time-lock encryption. Recipient-held keys cannot be recalled by this service.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
import time
from typing import Any, Literal
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator, model_validator

DOMAIN = b'skylee-crypto-v4\x00'
MAX_PAYLOAD = 4 * 1024 * 1024
MAX_PACKAGE = 6 * 1024 * 1024
SHA = r'^[0-9a-f]{64}$'


class CryptoError(ValueError):
    pass


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode('ascii')


def un64(value: str, *, size: int | None = None, maximum: int = MAX_PACKAGE) -> bytes:
    if not isinstance(value, str) or len(value) > 4 * ((maximum + 2) // 3):
        raise CryptoError('Invalid encoded artifact size')
    try:
        result = base64.b64decode(value, altchars=b'-_', validate=True)
    except (ValueError, UnicodeError):
        raise CryptoError('Invalid base64url artifact') from None
    if len(result) > maximum or (size is not None and len(result) != size) or b64(result) != value:
        raise CryptoError('Noncanonical or incorrectly sized artifact')
    return result


def public_key(key: Any) -> str:
    return b64(key.public_key().public_bytes_raw())


def sign_message(body: dict, key: Ed25519PrivateKey) -> dict:
    raw = canonical(body)
    if len(raw) > MAX_PACKAGE * 2:
        raise CryptoError('Signed artifact exceeds limit')
    return {'body': body, 'signer': public_key(key), 'signature': b64(key.sign(DOMAIN + raw))}


def verify_message(envelope: dict, trusted_public_key: str, protocol: str, *, maximum: int = MAX_PACKAGE) -> dict:
    if not isinstance(envelope, dict) or set(envelope) != {'body', 'signer', 'signature'}:
        raise CryptoError('Invalid signed envelope')
    body = envelope['body']
    if not isinstance(body, dict) or body.get('protocol') != protocol or envelope['signer'] != trusted_public_key:
        raise CryptoError('Untrusted signer or protocol')
    raw = canonical(body)
    if len(raw) > maximum:
        raise CryptoError('Signed artifact exceeds limit')
    try:
        Ed25519PublicKey.from_public_bytes(un64(trusted_public_key, size=32)).verify(
            un64(envelope['signature'], size=64), DOMAIN + raw)
    except InvalidSignature:
        raise CryptoError('Artifact signature is invalid') from None
    return body


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Recipient(StrictModel):
    recipient_id: UUID
    encryption_key: str = Field(min_length=44, max_length=44)
    signing_key: str = Field(min_length=44, max_length=44)

    @field_validator('encryption_key', 'signing_key')
    @classmethod
    def valid_key(cls, value):
        un64(value, size=32)
        return value


class VaultPolicy(StrictModel):
    not_before: StrictInt = Field(ge=1, le=253402300799)
    expires_at: StrictInt = Field(ge=1, le=253402300799)
    heartbeat_seconds: StrictInt = Field(ge=60, le=2592000)
    recovery_public_key: str = Field(min_length=44, max_length=44)
    release_authority_key: str = Field(min_length=44, max_length=44)

    @field_validator('recovery_public_key', 'release_authority_key')
    @classmethod
    def valid_key(cls, value):
        un64(value, size=32)
        return value

    @model_validator(mode='after')
    def times(self):
        if self.expires_at <= self.not_before:
            raise CryptoError('Vault expiry must follow its release deadline')
        return self


class VaultHeader(StrictModel):
    vault_id: UUID
    tenant_id: UUID
    owner_id: UUID
    created_at: StrictInt = Field(ge=1)
    owner_signing_key: str = Field(min_length=44, max_length=44)
    threshold: StrictInt = Field(ge=2, le=16)
    recipients: list[Recipient] = Field(min_length=2, max_length=16)
    payload_size: StrictInt = Field(ge=0, le=MAX_PAYLOAD)
    policy: VaultPolicy

    @model_validator(mode='after')
    def structure(self):
        un64(self.owner_signing_key, size=32)
        if self.threshold > len(self.recipients):
            raise CryptoError('Threshold exceeds recipient count')
        for field in ('recipient_id', 'encryption_key', 'signing_key'):
            if len({getattr(r, field) for r in self.recipients}) != len(self.recipients):
                raise CryptoError('Recipient identities and keys must be distinct')
        if not self.created_at <= self.policy.not_before < self.policy.expires_at <= self.created_at + 3650 * 86400:
            raise CryptoError('Invalid vault lifetime')
        return self


class Cipher(StrictModel):
    nonce: str = Field(min_length=16, max_length=16)
    ciphertext: str = Field(min_length=24, max_length=4 * ((MAX_PAYLOAD + 18) // 3))


class Box(StrictModel):
    ephemeral_public_key: str = Field(min_length=44, max_length=44)
    salt: str = Field(min_length=44, max_length=44)
    nonce: str = Field(min_length=16, max_length=16)
    ciphertext: str = Field(min_length=24, max_length=4096)


class EncryptedShare(StrictModel):
    recipient_id: UUID
    index: StrictInt = Field(ge=1, le=16)
    box: Box


class VaultBody(StrictModel):
    protocol: Literal['skylee.threshold.package.v1']
    header: VaultHeader
    wrapped_key: Cipher
    payload: Cipher
    shares: list[EncryptedShare] = Field(min_length=2, max_length=16)


def seal_box(data: bytes, recipient_key: str, aad: bytes) -> dict:
    ephemeral = X25519PrivateKey.generate()
    recipient = X25519PublicKey.from_public_bytes(un64(recipient_key, size=32))
    salt, nonce = os.urandom(32), os.urandom(12)
    public = public_key(ephemeral)
    bound = DOMAIN + canonical(['x25519-aes256gcm-v1', recipient_key, public, b64(aad)])
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=bound).derive(ephemeral.exchange(recipient))
    return {'ephemeral_public_key': public, 'salt': b64(salt), 'nonce': b64(nonce),
            'ciphertext': b64(AESGCM(key).encrypt(nonce, data, bound))}


def open_box(box: dict, recipient_key: X25519PrivateKey, aad: bytes) -> bytes:
    value = Box.model_validate(box)
    public = public_key(recipient_key)
    bound = DOMAIN + canonical(['x25519-aes256gcm-v1', public, value.ephemeral_public_key, b64(aad)])
    try:
        shared = recipient_key.exchange(X25519PublicKey.from_public_bytes(un64(value.ephemeral_public_key, size=32)))
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=un64(value.salt, size=32), info=bound).derive(shared)
        return AESGCM(key).decrypt(un64(value.nonce, size=12), un64(value.ciphertext, maximum=3072), bound)
    except (InvalidTag, ValueError):
        raise CryptoError('Recipient envelope could not be authenticated') from None


def _share_aad(header: dict, index: int, recipient_id: str) -> bytes:
    return DOMAIN + canonical(['threshold-share-v1', digest(header), index, recipient_id])


def seal_payload(payload: bytes, *, tenant_id: UUID, owner_id: UUID, recipients: list[dict], threshold: int,
                 policy: dict, owner_key: Ed25519PrivateKey, vault_id: UUID | None = None, now: int | None = None) -> dict:
    """Run on the owner's client, never in an inference/API worker."""
    from Crypto.Protocol.SecretSharing import Shamir
    if not isinstance(payload, bytes) or len(payload) > MAX_PAYLOAD:
        raise CryptoError('Invalid payload size')
    now = int(time.time()) if now is None else now
    header = VaultHeader(vault_id=vault_id or uuid4(), tenant_id=tenant_id, owner_id=owner_id,
        created_at=now, owner_signing_key=public_key(owner_key), threshold=threshold, recipients=recipients,
        payload_size=len(payload), policy=policy).model_dump(mode='json')
    wrapping_key, data_key = os.urandom(32), os.urandom(32)
    first = Shamir.split(threshold, len(recipients), wrapping_key[:16])
    second = dict(Shamir.split(threshold, len(recipients), wrapping_key[16:]))
    shares = []
    for (index, first_half), recipient in zip(first, header['recipients']):
        share = first_half + second[index]
        shares.append({'recipient_id': recipient['recipient_id'], 'index': index,
            'box': seal_box(share, recipient['encryption_key'], _share_aad(header, index, recipient['recipient_id']))})
    associated = bytes.fromhex(digest(header))
    key_nonce, payload_nonce = os.urandom(12), os.urandom(12)
    body = {'protocol': 'skylee.threshold.package.v1', 'header': header,
        'wrapped_key': {'nonce': b64(key_nonce), 'ciphertext': b64(AESGCM(wrapping_key).encrypt(key_nonce, data_key, DOMAIN + b'wrap\x00' + associated))},
        'payload': {'nonce': b64(payload_nonce), 'ciphertext': b64(AESGCM(data_key).encrypt(payload_nonce, payload, DOMAIN + b'payload\x00' + associated))},
        'shares': shares}
    return sign_message(body, owner_key)


def verify_package(package: dict, trusted_owner_key: str, *, tenant_id: UUID | None = None,
                   owner_id: UUID | None = None, now: int | None = None) -> VaultBody:
    body = VaultBody.model_validate(verify_message(package, trusted_owner_key, 'skylee.threshold.package.v1'))
    now = int(time.time()) if now is None else now
    header = body.header
    if header.owner_signing_key != trusted_owner_key or (tenant_id is not None and header.tenant_id != tenant_id) or (owner_id is not None and header.owner_id != owner_id):
        raise CryptoError('Vault owner or tenant differs from the authorized identity')
    if header.created_at > now + 60 or now >= header.policy.expires_at:
        raise CryptoError('Vault package is not live')
    if len(body.shares) != len(header.recipients):
        raise CryptoError('Incomplete recipient envelopes')
    for index, (recipient, share) in enumerate(zip(header.recipients, body.shares), start=1):
        if share.index != index or share.recipient_id != recipient.recipient_id:
            raise CryptoError('Recipient share order or index mismatch')
        un64(share.box.ephemeral_public_key, size=32)
        un64(share.box.salt, size=32)
        un64(share.box.nonce, size=12)
        un64(share.box.ciphertext, size=48)
    un64(body.wrapped_key.nonce, size=12)
    un64(body.wrapped_key.ciphertext, size=48)
    un64(body.payload.nonce, size=12)
    un64(body.payload.ciphertext, size=header.payload_size + 16)
    return body


class ReleaseBody(StrictModel):
    protocol: Literal['skylee.threshold.release.v1']
    vault_id: UUID
    tenant_id: UUID
    owner_id: UUID
    package_sha256: str = Field(pattern=SHA)
    revision: StrictInt = Field(ge=1)
    action: Literal['release']
    issued_at: StrictInt = Field(ge=1)
    not_before: StrictInt = Field(ge=1)
    expires_at: StrictInt = Field(ge=1)
    recovery_public_key: str = Field(min_length=44, max_length=44)
    nonce: UUID


def sign_release_certificate(body: dict, key: Ed25519PrivateKey) -> dict:
    """Root's atomic policy controller calls this after winning its release CAS."""
    return sign_message(ReleaseBody.model_validate(body).model_dump(mode='json'), key)


def verify_release(certificate: dict, package: dict, trusted_owner_key: str, trusted_release_key: str,
                   *, now: int | None = None, expected_revision: int | None = None) -> tuple[VaultBody, ReleaseBody]:
    now = int(time.time()) if now is None else now
    vault = verify_package(package, trusted_owner_key, now=now)
    if vault.header.policy.release_authority_key != trusted_release_key:
        raise CryptoError('Untrusted release policy authority')
    release = ReleaseBody.model_validate(verify_message(certificate, trusted_release_key, 'skylee.threshold.release.v1', maximum=16384))
    if expected_revision is not None and (type(expected_revision) is not int or release.revision != expected_revision):
        raise CryptoError('Release policy revision differs from the authenticated state')
    if (release.vault_id, release.tenant_id, release.owner_id) != (vault.header.vault_id, vault.header.tenant_id, vault.header.owner_id):
        raise CryptoError('Release scope mismatch')
    if release.package_sha256 != digest(package) or release.recovery_public_key != vault.header.policy.recovery_public_key:
        raise CryptoError('Release ciphertext or recovery-key mismatch')
    if not vault.header.policy.not_before <= release.not_before <= release.issued_at <= now < release.expires_at <= vault.header.policy.expires_at:
        raise CryptoError('Release is early, expired or outside vault policy')
    if release.expires_at - release.issued_at > 900:
        raise CryptoError('Release certificate lifetime exceeds fifteen minutes')
    return vault, release


class ShareReleaseBody(StrictModel):
    protocol: Literal['skylee.threshold.share-release.v1']
    vault_id: UUID
    package_sha256: str = Field(pattern=SHA)
    certificate_sha256: str = Field(pattern=SHA)
    recipient_id: UUID
    index: StrictInt = Field(ge=1, le=16)
    recovery_public_key: str = Field(min_length=44, max_length=44)
    box: Box


def release_share(package: dict, certificate: dict, *, trusted_owner_key: str, trusted_release_key: str,
                  recipient_id: UUID, recipient_key: X25519PrivateKey, signing_key: Ed25519PrivateKey,
                  now: int | None = None, expected_revision: int | None = None) -> dict:
    """A custodian locally decrypts one share and re-encrypts it for recovery."""
    vault, release = verify_release(certificate, package, trusted_owner_key, trusted_release_key, now=now, expected_revision=expected_revision)
    selected = [(i, r) for i, r in enumerate(vault.header.recipients, start=1) if r.recipient_id == recipient_id]
    if len(selected) != 1:
        raise CryptoError('Unknown share recipient')
    index, recipient = selected[0]
    if recipient.encryption_key != public_key(recipient_key) or recipient.signing_key != public_key(signing_key):
        raise CryptoError('Custodian keys do not match enrollment')
    share = open_box(vault.shares[index - 1].box.model_dump(), recipient_key,
        _share_aad(vault.header.model_dump(mode='json'), index, str(recipient_id)))
    if len(share) != 32:
        raise CryptoError('Invalid share length')
    body = {'protocol': 'skylee.threshold.share-release.v1', 'vault_id': str(release.vault_id),
        'package_sha256': digest(package), 'certificate_sha256': digest(certificate), 'recipient_id': str(recipient_id),
        'index': index, 'recovery_public_key': release.recovery_public_key}
    body['box'] = seal_box(share, release.recovery_public_key, DOMAIN + canonical(body))
    return sign_message(body, signing_key)


def recover_payload(package: dict, certificate: dict, releases: list[dict], *, trusted_owner_key: str,
                    trusted_release_key: str, recovery_key: X25519PrivateKey, now: int | None = None,
                    expected_revision: int | None = None) -> bytes:
    """Offline quorum recovery; never registered as a gateway operation."""
    from Crypto.Protocol.SecretSharing import Shamir
    vault, release = verify_release(certificate, package, trusted_owner_key, trusted_release_key, now=now, expected_revision=expected_revision)
    if public_key(recovery_key) != release.recovery_public_key:
        raise CryptoError('Wrong recovery recipient')
    if not vault.header.threshold <= len(releases) <= len(vault.header.recipients):
        raise CryptoError('Insufficient or excessive recipient releases')
    recipients = {str(r.recipient_id): (i, r) for i, r in enumerate(vault.header.recipients, start=1)}
    seen: set[int] = set()
    shares: list[tuple[int, bytes]] = []
    for envelope in releases:
        if not isinstance(envelope, dict) or not isinstance(envelope.get('body'), dict):
            raise CryptoError('Invalid recipient release')
        identity = envelope['body'].get('recipient_id')
        if identity not in recipients:
            raise CryptoError('Unknown release contributor')
        index, recipient = recipients[identity]
        part = ShareReleaseBody.model_validate(verify_message(envelope, recipient.signing_key, 'skylee.threshold.share-release.v1', maximum=16384))
        if part.index != index or index in seen:
            raise CryptoError('Duplicate or mismatched threshold shares')
        if part.vault_id != release.vault_id or part.package_sha256 != digest(package) or part.certificate_sha256 != digest(certificate) or part.recovery_public_key != release.recovery_public_key:
            raise CryptoError('Mixed vault, certificate or recovery context')
        seen.add(index)
        associated = part.model_dump(mode='json', exclude={'box'})
        share = open_box(part.box.model_dump(), recovery_key, DOMAIN + canonical(associated))
        if len(share) != 32:
            raise CryptoError('Invalid threshold share')
        shares.append((index, share))
    shares.sort()
    # PyCryptodome requires exactly t shares. Authenticate every supplied release
    # above; do not search combinations to turn this into a share-validity oracle.
    selected = shares[:vault.header.threshold]
    wrapping_key = Shamir.combine([(i, value[:16]) for i, value in selected]) + Shamir.combine([(i, value[16:]) for i, value in selected])
    associated = bytes.fromhex(digest(vault.header.model_dump(mode='json')))
    try:
        data_key = AESGCM(wrapping_key).decrypt(un64(vault.wrapped_key.nonce, size=12),
            un64(vault.wrapped_key.ciphertext, size=48), DOMAIN + b'wrap\x00' + associated)
        return AESGCM(data_key).decrypt(un64(vault.payload.nonce, size=12),
            un64(vault.payload.ciphertext, size=vault.header.payload_size + 16), DOMAIN + b'payload\x00' + associated)
    except InvalidTag:
        raise CryptoError('Quorum recovery authentication failed') from None


class RegisterVault(StrictModel):
    package: dict
    trusted_owner_key: str = Field(min_length=44, max_length=44)
    source_ids: list[UUID] = Field(default_factory=list, max_length=32)

    @model_validator(mode='after')
    def validate_package(self):
        verify_package(self.package, self.trusted_owner_key)
        return self


class VaultTransition(StrictModel):
    vault_id: UUID
    expected_revision: StrictInt = Field(ge=1)


OPERATIONS = {'threshold.register': RegisterVault, 'threshold.heartbeat': VaultTransition,
              'threshold.release': VaultTransition, 'threshold.cancel': VaultTransition}
CONSENTS = {'threshold.register': 'memory', 'threshold.heartbeat': 'memory', 'threshold.release': 'memory'}


async def perform(ctx, operation: str, payload: dict) -> dict:
    data = OPERATIONS[operation].model_validate(payload)
    if isinstance(data, RegisterVault):
        await ctx.require_consent('memory')
        vault = verify_package(data.package, data.trusted_owner_key, tenant_id=ctx.tenant, owner_id=ctx.owner)
        ctx.require_valid_until(datetime.fromtimestamp(vault.header.policy.expires_at, timezone.utc))
        from .provenance import ReceiptSigner
        if ReceiptSigner(ctx.settings).public != vault.header.policy.release_authority_key:
            raise CryptoError('Vault must pin this deployment policy-receipt key')
        record_id = await ctx.store.create('threshold.package', {'package': data.package, 'trusted_owner_key': data.trusted_owner_key},
            parents=data.source_ids, metadata={'opaque_crypto_artifact': True, 'vault_id': str(vault.header.vault_id)})
        await ctx.crypto_claim('threshold.package', vault.header.vault_id, digest(data.package), record_id)
        result = await ctx.threshold_register(vault.header.vault_id, record_id, digest(data.package), vault.header.policy.model_dump())
        return {**result, 'record_id': str(record_id), 'server_has_plaintext_shares': False}
    if operation != 'threshold.cancel':
        await ctx.require_consent('memory')
    return await ctx.threshold_transition(data.vault_id, data.expected_revision, operation.split('.')[1], {})
