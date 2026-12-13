"""Explicit, signed, single-key CKKS cohort experiments.

This is not MPC, a zero-knowledge proof, differential privacy or ORAM. The cohort
key custodian is trusted and could decrypt submitted ciphertexts. Contributors
must use trusted clients: signatures authenticate origin, not correct encryption
or normalized model outputs. Exact CKKS decryptions never become server records.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import signal
import struct
import sys
import time
from typing import Literal
from uuid import UUID, uuid4, uuid5, NAMESPACE_URL

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import Field, StrictInt, field_validator, model_validator

from .threshold_vault import CryptoError, StrictModel, SHA, b64, canonical, digest, public_key, sign_message, un64, verify_message

PARAMETERS = {'library': 'tenseal-0.3.18', 'scheme': 'CKKS', 'poly_modulus_degree': 4096,
              'coeff_mod_bit_sizes': [35, 29, 35], 'scale_bits': 29}
# Deterministic SEAL parameter fingerprint from the pinned coefficient primes.
# TenSEAL 0.3.18 does not bind seal::Modulus, so comparing coeff_modulus() in
# Python fails. The full native parameter identifier binds those same primes.
PARAMETER_ID = (6033471249356162432, 16036611304969680103, 3759225366254311356, 9952279187642854449)
MAX_CONTEXT_BYTES = 6_100_000
MAX_CIPHERTEXT_BYTES = 262144
MAX_NATIVE_INPUT = 12 * 1024 * 1024
MAX_NATIVE_OUTPUT = 512 * 1024


def _varint(data: memoryview, offset: int) -> tuple[int, int]:
    value = 0
    start = offset
    for shift in range(0, 70, 7):
        if offset >= len(data):
            raise CryptoError('Truncated protobuf integer')
        part = data[offset]
        offset += 1
        value |= (part & 127) << shift
        if not part & 128:
            if value > 2**64 - 1 or offset - start != max(1, (value.bit_length() + 6) // 7):
                raise CryptoError('Noncanonical protobuf integer')
            return value, offset
    raise CryptoError('Oversized protobuf integer')


def _fields(raw: bytes | memoryview, allowed: dict[int, int]) -> dict:
    """Small, strict protobuf wire scanner; no native deserialization at admission.

    The accepted field numbers/types are pinned to TenSEAL 0.3.18's shipped
    tensealcontext.proto and tensors.proto. Unknown or duplicate fields fail.
    """
    view = memoryview(raw)
    offset = 0
    result = {}
    while offset < len(view):
        tag, offset = _varint(view, offset)
        number, wire = tag >> 3, tag & 7
        if number in result or allowed.get(number) != wire:
            raise CryptoError('Forbidden, duplicate or unknown protobuf field')
        if wire == 0:
            value, offset = _varint(view, offset)
        elif wire == 1:
            if offset + 8 > len(view):
                raise CryptoError('Truncated fixed-width protobuf field')
            value = view[offset:offset + 8]
            offset += 8
        elif wire == 2:
            size, offset = _varint(view, offset)
            if size > len(view) - offset:
                raise CryptoError('Truncated protobuf bytes')
            value = view[offset:offset + size]
            offset += size
        else:
            raise CryptoError('Unsupported protobuf wire type')
        result[number] = value
    return result


def public_context_bytes(encoded: str) -> bytes:
    raw = un64(encoded, maximum=MAX_CONTEXT_BYTES)
    # private_context is field 3: never accepted, including an empty field.
    outer = _fields(raw, {1: 2, 2: 2, 4: 0})
    if not {1, 2}.issubset(outer) or outer.get(4, 0) != 0 or len(outer[1]) > 16384:
        raise CryptoError('Not an asymmetric public CKKS context')
    inner = _fields(outer[2], {1: 2, 2: 0, 3: 1, 4: 2, 5: 2})
    if not {1, 3, 4, 5}.issubset(inner) or any(not len(inner[k]) for k in (1, 4, 5)):
        raise CryptoError('Public context needs public, relinearization and rotation keys')
    if inner.get(2, 0) != 7 or struct.unpack('<d', inner[3])[0] != 2**29:
        raise CryptoError('Unsupported CKKS scale or automatic evaluation flags')
    return raw


def ciphertext_bytes(encoded: str, size: int) -> bytes:
    raw = un64(encoded, maximum=MAX_CIPHERTEXT_BYTES)
    fields = _fields(raw, {1: 2, 2: 2, 3: 1})
    if set(fields) != {1, 2, 3}:
        raise CryptoError('Incomplete CKKS vector')
    count, offset = _varint(fields[1], 0)
    if count != size or offset != len(fields[1]) or not len(fields[2]):
        raise CryptoError('Exactly one bounded ciphertext vector is required')
    if struct.unpack('<d', fields[3])[0] != 2**29:
        raise CryptoError('Ciphertext scale differs from cohort')
    return raw


def _tenseal():
    try:
        import tenseal
    except ImportError:
        raise CryptoError('Install the optional requirements-crypto.txt in the dedicated crypto environment') from None
    if tenseal.__version__ != '0.3.18':
        raise CryptoError('Unsupported TenSEAL version; requalification is required')
    return tenseal


def _validate_native(context, *, secret: bool = False):
    key_data = context.seal_context().data.key_context_data()
    parms = key_data.parms()
    if (int(parms.scheme()) != 2 or parms.poly_modulus_degree() != 4096 or
        tuple(key_data.parms_id()) != PARAMETER_ID or key_data.total_coeff_modulus_bit_count() != 99 or context.global_scale != 2**29 or
        not context.seal_context().data.parameters_set() or not context.has_public_key() or
        context.has_secret_key() != secret or not context.has_relin_keys() or not context.has_galois_keys()):
        raise CryptoError('Context does not match the fixed CKKS policy')
    if not context.auto_mod_switch or not context.auto_relin or not context.auto_rescale:
        raise CryptoError('Unsupported CKKS evaluation flags')
    return context


def key_fingerprint(context) -> str:
    return hashlib.sha256(context.serialize(save_secret_key=False, save_galois_keys=False, save_relin_keys=False)).hexdigest()


class Member(StrictModel):
    member_id: UUID
    tenant_id: UUID
    owner_id: UUID
    diversity_group: str = Field(pattern=r'^[a-z0-9][a-z0-9_-]{2,63}$')
    signing_key: str = Field(min_length=44, max_length=44)

    @field_validator('signing_key')
    @classmethod
    def key(cls, value):
        un64(value, size=32)
        return value


class Cohort(StrictModel):
    protocol: Literal['skylee.exchange.cohort.v1']
    cohort_id: UUID
    created_at: StrictInt = Field(ge=1)
    expires_at: StrictInt = Field(ge=1)
    context_sha256: str = Field(pattern=SHA)
    key_sha256: str = Field(pattern=SHA)
    model_sha256: str = Field(pattern=SHA)
    dimensions: StrictInt = Field(ge=8, le=384)
    normalization: Literal['l2-v1']
    parameters: dict
    members: list[Member] = Field(min_length=3, max_length=6)
    custodian_id: UUID
    convergence_threshold: float = Field(ge=0, le=.98, allow_inf_nan=False)
    uncertainty_margin: float = Field(ge=.02, le=.2, allow_inf_nan=False)
    trusted_client_research_acknowledged: Literal[True]

    @model_validator(mode='after')
    def policy(self):
        if self.parameters != PARAMETERS or not self.created_at < self.expires_at <= self.created_at + 7 * 86400:
            raise CryptoError('Invalid cohort cryptographic policy or lifetime')
        for values in ([m.member_id for m in self.members], [m.signing_key for m in self.members],
                       [(m.tenant_id, m.owner_id) for m in self.members]):
            if len(set(values)) != len(self.members):
                raise CryptoError('Cohort identities and signing keys must be distinct')
        if len({m.diversity_group for m in self.members}) < 3:
            raise CryptoError('At least three declared diversity groups are required')
        if self.custodian_id not in {m.member_id for m in self.members}:
            raise CryptoError('The key custodian must be a contributing member')
        if self.convergence_threshold + self.uncertainty_margin > 1:
            raise CryptoError('Threshold plus uncertainty margin exceeds cosine range')
        return self


def verify_cohort(envelope: dict, trusted_custodian_key: str, encoded_context: str | None = None, *, now: int | None = None) -> Cohort:
    cohort = Cohort.model_validate(verify_message(envelope, trusted_custodian_key, 'skylee.exchange.cohort.v1', maximum=32768))
    now = int(time.time()) if now is None else now
    member = next(m for m in cohort.members if m.member_id == cohort.custodian_id)
    if member.signing_key != trusted_custodian_key or cohort.created_at > now + 60 or cohort.expires_at <= now:
        raise CryptoError('Cohort signer or validity period is invalid')
    if encoded_context is not None:
        raw = public_context_bytes(encoded_context)
        if hashlib.sha256(raw).hexdigest() != cohort.context_sha256:
            raise CryptoError('Public context differs from signed cohort')
    return cohort


def create_cohort(*, members: list[dict], custodian_id: UUID, signing_key: Ed25519PrivateKey, model_sha256: str,
                  dimensions: int, expires_at: int, threshold: float = .8, margin: float = .02,
                  acknowledged: bool = False, now: int | None = None) -> tuple[dict, str, bytes]:
    """Client-only ceremony. A fresh secret key is generated for this one cohort."""
    if not acknowledged:
        raise CryptoError('The single-key trusted-client research boundary must be explicitly acknowledged')
    ts = _tenseal()
    now = int(time.time()) if now is None else now
    context = ts.context(ts.SCHEME_TYPE.CKKS, poly_modulus_degree=4096, coeff_mod_bit_sizes=[35, 29, 35], n_threads=1)
    context.global_scale = 2**29
    context.generate_galois_keys()
    _validate_native(context, secret=True)
    raw = context.serialize(save_secret_key=False)
    encoded = b64(raw)
    public_context_bytes(encoded)
    cohort = Cohort(protocol='skylee.exchange.cohort.v1', cohort_id=uuid4(), created_at=now, expires_at=expires_at,
        context_sha256=hashlib.sha256(raw).hexdigest(), key_sha256=key_fingerprint(context), model_sha256=model_sha256,
        dimensions=dimensions, normalization='l2-v1', parameters=PARAMETERS, members=members, custodian_id=custodian_id,
        convergence_threshold=threshold, uncertainty_margin=margin, trusted_client_research_acknowledged=True)
    envelope = sign_message(cohort.model_dump(mode='json'), signing_key)
    verify_cohort(envelope, public_key(signing_key), encoded, now=now)
    return envelope, encoded, context.serialize(save_secret_key=True)


class Contribution(StrictModel):
    protocol: Literal['skylee.exchange.contribution.v1']
    cohort_id: UUID
    cohort_sha256: str = Field(pattern=SHA)
    context_sha256: str = Field(pattern=SHA)
    member_id: UUID
    tenant_id: UUID
    owner_id: UUID
    model_sha256: str = Field(pattern=SHA)
    dimensions: StrictInt = Field(ge=8, le=384)
    normalization: Literal['l2-v1']
    created_at: StrictInt = Field(ge=1)
    expires_at: StrictInt = Field(ge=1)
    nonce: UUID
    scope: Literal['shared_patterns']
    explicitly_released: Literal[True]
    ciphertext: str = Field(max_length=4 * ((MAX_CIPHERTEXT_BYTES + 2) // 3))

    @model_validator(mode='after')
    def cipher(self):
        ciphertext_bytes(self.ciphertext, self.dimensions)
        return self


def verify_contribution(envelope: dict, cohort_envelope: dict, cohort: Cohort, *, now: int | None = None) -> Contribution:
    now = int(time.time()) if now is None else now
    if not isinstance(envelope, dict) or not isinstance(envelope.get('body'), dict):
        raise CryptoError('Invalid contribution envelope')
    identity = envelope['body'].get('member_id')
    matches = [m for m in cohort.members if str(m.member_id) == identity]
    if len(matches) != 1:
        raise CryptoError('Contributor is not an enrolled cohort member')
    member = matches[0]
    value = Contribution.model_validate(verify_message(envelope, member.signing_key, 'skylee.exchange.contribution.v1', maximum=400000))
    if ((value.tenant_id, value.owner_id) != (member.tenant_id, member.owner_id) or value.cohort_id != cohort.cohort_id or
        value.cohort_sha256 != digest(cohort_envelope) or value.context_sha256 != cohort.context_sha256 or
        value.model_sha256 != cohort.model_sha256 or value.dimensions != cohort.dimensions):
        raise CryptoError('Contribution owner, model, cohort or key context mismatch')
    if not cohort.created_at <= value.created_at <= now + 60 or not now < value.expires_at <= cohort.expires_at:
        raise CryptoError('Contribution release has expired or is not yet valid')
    return value


def encrypt_contribution(cohort_envelope: dict, encoded_context: str, *, trusted_custodian_key: str,
                         member_id: UUID, signing_key: Ed25519PrivateKey, embedding: list[float],
                         model_sha256: str, explicit_release: bool = False, now: int | None = None) -> dict:
    if not explicit_release:
        raise CryptoError('Contributor must explicitly release this encrypted artifact')
    now = int(time.time()) if now is None else now
    cohort = verify_cohort(cohort_envelope, trusted_custodian_key, encoded_context, now=now)
    members = [m for m in cohort.members if m.member_id == member_id]
    if len(members) != 1 or members[0].signing_key != public_key(signing_key) or model_sha256 != cohort.model_sha256:
        raise CryptoError('Contributor key or embedding model differs from enrollment')
    if not isinstance(embedding, list) or len(embedding) != cohort.dimensions or any(type(x) not in (float, int) or not math.isfinite(x) or abs(x) > 1e6 for x in embedding):
        raise CryptoError('Invalid embedding vector')
    norm = math.sqrt(math.fsum(float(x) ** 2 for x in embedding))
    if norm < 1e-12:
        raise CryptoError('Zero-length embedding cannot be normalized')
    ts = _tenseal()
    context = _validate_native(ts.context_from(public_context_bytes(encoded_context), n_threads=1))
    if key_fingerprint(context) != cohort.key_sha256:
        raise CryptoError('Public key fingerprint mismatch')
    cipher = b64(ts.ckks_vector(context, [float(x) / norm for x in embedding]).serialize())
    member = members[0]
    body = Contribution(protocol='skylee.exchange.contribution.v1', cohort_id=cohort.cohort_id,
        cohort_sha256=digest(cohort_envelope), context_sha256=cohort.context_sha256, member_id=member.member_id,
        tenant_id=member.tenant_id, owner_id=member.owner_id, model_sha256=model_sha256, dimensions=cohort.dimensions,
        normalization='l2-v1', created_at=now, expires_at=cohort.expires_at, nonce=uuid4(), scope='shared_patterns',
        explicitly_released=True, ciphertext=cipher).model_dump(mode='json')
    return sign_message(body, signing_key)


def _complete_contributions(envelopes: list[dict], cohort_envelope: dict, cohort: Cohort, now: int) -> list[tuple[dict, Contribution]]:
    if len(envelopes) != len(cohort.members):
        raise CryptoError('Every enrolled member must contribute exactly once; subset queries are disabled')
    values = [(item, verify_contribution(item, cohort_envelope, cohort, now=now)) for item in envelopes]
    if {v.member_id for _, v in values} != {m.member_id for m in cohort.members}:
        raise CryptoError('Duplicate or missing contributors')
    if len({v.nonce for _, v in values}) != len(values) or len({v.ciphertext for _, v in values}) != len(values):
        raise CryptoError('Replayed contribution nonce or ciphertext')
    return sorted(values, key=lambda item: str(item[1].member_id))


def evaluate_artifacts(cohort_envelope: dict, encoded_context: str, contributions: list[dict], *,
                       trusted_custodian_key: str, now: int | None = None) -> dict:
    """Public-key-only homomorphic sum of all pairwise normalized dot products."""
    now = int(time.time()) if now is None else now
    cohort = verify_cohort(cohort_envelope, trusted_custodian_key, encoded_context, now=now)
    values = _complete_contributions(contributions, cohort_envelope, cohort, now)
    ts = _tenseal()
    context = _validate_native(ts.context_from(public_context_bytes(encoded_context), n_threads=1))
    if key_fingerprint(context) != cohort.key_sha256:
        raise CryptoError('Public key fingerprint mismatch')
    encrypted = [ts.ckks_vector_from(context, ciphertext_bytes(v.ciphertext, cohort.dimensions)) for _, v in values]
    if any(v.size() != cohort.dimensions for v in encrypted):
        raise CryptoError('Native vector dimensions differ')
    total = None
    for i in range(len(encrypted)):
        for j in range(i + 1, len(encrypted)):
            dot = encrypted[i].dot(encrypted[j])
            total = dot if total is None else total + dot
    cipher = b64(total.serialize())
    ciphertext_bytes(cipher, 1)
    return {'protocol': 'skylee.exchange.evaluation.v1', 'algorithm': 'all-member-pairwise-cosine-sum-v1',
        'cohort_id': str(cohort.cohort_id), 'cohort_sha256': digest(cohort_envelope), 'context_sha256': cohort.context_sha256,
        'member_ids': [str(v.member_id) for _, v in values], 'contribution_sha256': [digest(item) for item, _ in values],
        'expires_at': min(v.expires_at for _, v in values),
        'pair_count': len(values) * (len(values) - 1) // 2, 'ciphertext': cipher}


class Alert(StrictModel):
    protocol: Literal['skylee.exchange.alert.v1']
    cohort_id: UUID
    cohort_sha256: str = Field(pattern=SHA)
    evaluation_sha256: str = Field(pattern=SHA)
    contribution_sha256: list[str] = Field(min_length=3, max_length=6)
    member_ids: list[UUID] = Field(min_length=3, max_length=6)
    verdict: Literal['convergent', 'not_convergent', 'uncertain']
    issued_at: StrictInt = Field(ge=1)
    expires_at: StrictInt = Field(ge=1)
    exact_score_disclosed: Literal[False]


def finalize_alert(cohort_envelope: dict, encoded_context: str, contributions: list[dict], evaluation: dict,
                   *, trusted_custodian_key: str, secret_context: bytes, signing_key: Ed25519PrivateKey,
                   now: int | None = None) -> dict:
    """Custodian-only client operation. Recompute before any private decryption.

    The protocol emits one ternary decision. This reduces disclosure but is not a
    proof of malicious-ciphertext security or a formally private decryption oracle.
    """
    now = int(time.time()) if now is None else now
    cohort = verify_cohort(cohort_envelope, trusted_custodian_key, encoded_context, now=now)
    if public_key(signing_key) != trusted_custodian_key:
        raise CryptoError('Only the enrolled key custodian can finalize an alert')
    expected = evaluate_artifacts(cohort_envelope, encoded_context, contributions, trusted_custodian_key=trusted_custodian_key, now=now)
    if canonical(evaluation) != canonical(expected):
        raise CryptoError('Untrusted evaluation differs from prescribed public computation')
    if not 1 <= len(secret_context) <= 524288:
        raise CryptoError('Invalid private context size')
    ts = _tenseal()
    context = _validate_native(ts.context_from(secret_context, n_threads=1), secret=True)
    if key_fingerprint(context) != cohort.key_sha256:
        raise CryptoError('Wrong cohort decryption key')
    value = ts.ckks_vector_from(context, ciphertext_bytes(expected['ciphertext'], 1)).decrypt()
    if len(value) != 1 or not math.isfinite(value[0]):
        raise CryptoError('Invalid approximate aggregate')
    score = value[0] / expected['pair_count']
    if not -1.02 <= score <= 1.02:
        raise CryptoError('Aggregate is outside the normalized range; do not release a score')
    verdict = 'uncertain'
    if score >= cohort.convergence_threshold + cohort.uncertainty_margin:
        verdict = 'convergent'
    elif score <= cohort.convergence_threshold - cohort.uncertainty_margin:
        verdict = 'not_convergent'
    body = Alert(protocol='skylee.exchange.alert.v1', cohort_id=cohort.cohort_id, cohort_sha256=digest(cohort_envelope),
        evaluation_sha256=digest(expected), contribution_sha256=expected['contribution_sha256'], member_ids=expected['member_ids'],
        verdict=verdict, issued_at=now, expires_at=expected['expires_at'], exact_score_disclosed=False).model_dump(mode='json')
    return sign_message(body, signing_key)


async def native_worker(request: dict) -> dict:
    """Bound native work in a subprocess. This is NOT a security sandbox."""
    if os.name != 'posix':
        raise CryptoError('The server native-worker boundary currently requires POSIX resource limits')
    raw = canonical(request)
    if len(raw) > MAX_NATIVE_INPUT:
        raise CryptoError('Native worker input exceeds limit')
    environment = {'PATH': os.defpath, 'PYTHONPATH': str(Path(__file__).resolve().parents[2]),
        'OPENBLAS_NUM_THREADS': '1', 'OMP_NUM_THREADS': '1', 'MKL_NUM_THREADS': '1', 'PYTHONNOUSERSITE': '1'}
    process = await asyncio.create_subprocess_exec(sys.executable, '-m', __name__, '--native',
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        env=environment, start_new_session=True)
    async def send():
        process.stdin.write(raw)
        await process.stdin.drain()
        process.stdin.close()
    async def receive():
        result = bytearray()
        while chunk := await process.stdout.read(16384):
            result.extend(chunk)
            if len(result) > MAX_NATIVE_OUTPUT:
                raise CryptoError('Native worker output exceeds limit')
        return bytes(result)
    tasks = [asyncio.create_task(send()), asyncio.create_task(receive()), asyncio.create_task(process.wait())]
    try:
        values = await asyncio.wait_for(asyncio.gather(*tasks), 45)
        if values[2] != 0:
            raise CryptoError('Native crypto worker rejected the artifact')
        result = json.loads(values[1])
        if not isinstance(result, dict):
            raise CryptoError('Invalid native crypto result')
        return result
    except BaseException:
        if process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        await process.wait()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise


class ImportCohort(StrictModel):
    cohort: dict
    public_context: str = Field(max_length=4 * ((MAX_CONTEXT_BYTES + 2) // 3))
    trusted_custodian_key: str = Field(min_length=44, max_length=44)

    @model_validator(mode='after')
    def public_only(self):
        # Executed by service.submit before encrypting/persisting the task input.
        verify_cohort(self.cohort, self.trusted_custodian_key, self.public_context)
        return self


class ImportContribution(StrictModel):
    cohort_record_id: UUID
    contribution: dict
    source_ids: list[UUID] = Field(default_factory=list, max_length=32)

    @model_validator(mode='after')
    def cipher_only(self):
        if not isinstance(self.contribution.get('body'), dict):
            raise CryptoError('Invalid contribution envelope')
        Contribution.model_validate(self.contribution['body'])
        return self


class Evaluate(StrictModel):
    cohort_record_id: UUID
    contribution_record_ids: list[UUID] = Field(min_length=3, max_length=6)


class ImportAlert(StrictModel):
    cohort_record_id: UUID
    evaluation_record_id: UUID
    alert: dict


OPERATIONS = {'exchange.import_cohort': ImportCohort, 'exchange.import_contribution': ImportContribution,
              'exchange.evaluate': Evaluate, 'exchange.finalize_alert': ImportAlert}
CONSENTS = {name: 'shared_patterns' for name in OPERATIONS}


def _member(ctx, cohort: Cohort) -> Member:
    values = [m for m in cohort.members if (m.tenant_id, m.owner_id) == (ctx.tenant, ctx.owner)]
    if len(values) != 1:
        raise PermissionError('Only an explicitly enrolled contributor may access this cohort')
    return values[0]


def _enabled(ctx):
    if not getattr(ctx.settings, 'crypto_worker_enabled', False):
        raise CryptoError('Experimental CKKS requires an explicitly enabled dedicated trusted-cohort worker')


class CryptoReader:
    """Admit encrypted owner-private records before any potentially large decrypt."""
    LIMITS = {'exchange.cohort': 8_200_000, 'exchange.contribution': 400_000, 'exchange.evaluation': 100_000}

    def __init__(self, ctx):
        self.ctx, self.encrypted, self.plaintext = ctx, 0, 0

    async def get(self, record_id: UUID, kind: str) -> dict:
        record_id = UUID(str(record_id))
        maximum = self.LIMITS[kind]
        description = await self.ctx.store.describe(record_id, kind)
        size = description.get('metadata', {}).get('encrypted_bytes')
        # The existing vault envelope contains base64 AES-GCM ciphertext plus
        # a bounded KMS wrapping envelope; this is larger than plaintext JSON.
        encrypted_cap = 4 * ((maximum + 2) // 3) + 65536
        if (description.get('id') != str(record_id) or description.get('kind') != kind or
            type(size) is not int or not 0 < size <= encrypted_cap or self.encrypted + size > 16 * 1024 * 1024):
            raise CryptoError('Cryptographic record descriptor or encrypted byte budget is invalid')
        self.encrypted += size
        record = await self.ctx.store.get(record_id, kind)
        if record.get('id') != str(record_id) or record.get('kind') != kind:
            raise CryptoError('Cryptographic record identity changed during read')
        raw = canonical({'payload': record['payload'], 'metadata': record.get('metadata', {})})
        if len(raw) > maximum or self.plaintext + len(raw) > 12 * 1024 * 1024:
            raise CryptoError('Cryptographic record plaintext budget exceeded')
        self.plaintext += len(raw)
        if hashlib.sha256(raw).hexdigest() != description.get('content_hash'):
            raise CryptoError('Cryptographic record differs from its committed content')
        if record.get('parents', []) != description.get('parents', []):
            raise CryptoError('Cryptographic record lineage changed during read')
        return record


async def perform(ctx, operation: str, payload: dict) -> dict:
    await ctx.require_consent('shared_patterns')
    data = OPERATIONS[operation].model_validate(payload)
    if isinstance(data, ImportCohort):
        _enabled(ctx)
        cohort = verify_cohort(data.cohort, data.trusted_custodian_key, data.public_context)
        ctx.require_valid_until(datetime.fromtimestamp(cohort.expires_at, timezone.utc))
        _member(ctx, cohort)
        await native_worker({'action': 'inspect', 'cohort': data.cohort, 'public_context': data.public_context,
            'trusted_custodian_key': data.trusted_custodian_key})
        ctx.require_valid_until(datetime.fromtimestamp(cohort.expires_at, timezone.utc))
        record_id = await ctx.store.create('exchange.cohort', data.model_dump(mode='json'), parents=[], metadata={'opaque_crypto_artifact': True})
        await ctx.crypto_claim('exchange.cohort', cohort.cohort_id, digest(data.cohort), record_id)
        await ctx.crypto_claim('exchange.key', uuid5(NAMESPACE_URL, 'skylee-v4-key:' + cohort.key_sha256), cohort.context_sha256, record_id)
        return {'record_id': str(record_id), 'cohort_id': str(cohort.cohort_id), 'members': len(cohort.members), 'single_custodian': True}
    reader = CryptoReader(ctx)
    record = await reader.get(data.cohort_record_id, 'exchange.cohort')
    saved = record['payload']
    cohort = verify_cohort(saved['cohort'], saved['trusted_custodian_key'], saved['public_context'])
    ctx.require_valid_until(datetime.fromtimestamp(cohort.expires_at, timezone.utc))
    caller = _member(ctx, cohort)
    if isinstance(data, ImportContribution):
        value = verify_contribution(data.contribution, saved['cohort'], cohort)
        ctx.require_valid_until(datetime.fromtimestamp(value.expires_at, timezone.utc))
        if data.source_ids and value.member_id != caller.member_id:
            raise PermissionError('Only own contributions may claim internal source lineage')
        rid = await ctx.store.create('exchange.contribution', {'cohort_record_id': str(data.cohort_record_id), 'contribution': data.contribution},
            parents=[data.cohort_record_id, *data.source_ids], metadata={'opaque_crypto_artifact': True})
        nonce = uuid5(NAMESPACE_URL, f'skylee-v4-contribution:{cohort.cohort_id}:{value.member_id}')
        await ctx.crypto_claim('exchange.contribution', nonce, digest(data.contribution), rid)
        return {'record_id': str(rid), 'member_id': str(value.member_id), 'encrypted_only': True}
    if isinstance(data, Evaluate):
        _enabled(ctx)
        if len(set(data.contribution_record_ids)) != len(data.contribution_record_ids):
            raise CryptoError('Duplicate contribution records')
        contributions = []
        for rid in data.contribution_record_ids:
            item = await reader.get(rid, 'exchange.contribution')
            if item['payload']['cohort_record_id'] != str(data.cohort_record_id):
                raise CryptoError('Mixed cohort record lineage')
            contributions.append(item['payload']['contribution'])
        releases = _complete_contributions(contributions, saved['cohort'], cohort, int(time.time()))
        for _, release in releases:
            ctx.require_valid_until(datetime.fromtimestamp(release.expires_at, timezone.utc))
        result = await native_worker({'action': 'evaluate', 'cohort': saved['cohort'], 'public_context': saved['public_context'],
            'trusted_custodian_key': saved['trusted_custodian_key'], 'contributions': contributions})
        # Do not publish a computation whose enrolled release window elapsed
        # during native work. The DB clock publication fence checks again.
        for _, release in releases:
            ctx.require_valid_until(datetime.fromtimestamp(release.expires_at, timezone.utc))
        rid = await ctx.store.create('exchange.evaluation', {'cohort_record_id': str(data.cohort_record_id), 'evaluation': result},
            parents=[data.cohort_record_id, *data.contribution_record_ids], metadata={'opaque_crypto_artifact': True})
        await ctx.crypto_claim('exchange.evaluation', cohort.cohort_id, digest(result), rid)
        return {'record_id': str(rid), 'evaluation': result, 'plaintext_scores_available': False}
    evaluation_record = await reader.get(data.evaluation_record_id, 'exchange.evaluation')
    if evaluation_record['payload']['cohort_record_id'] != str(data.cohort_record_id):
        raise CryptoError('Alert and evaluation cohort differ')
    evaluation = evaluation_record['payload']['evaluation']
    if type(evaluation.get('expires_at')) is not int or evaluation['expires_at'] > cohort.expires_at:
        raise CryptoError('Invalid evaluation release window')
    ctx.require_valid_until(datetime.fromtimestamp(evaluation['expires_at'], timezone.utc))
    alert = Alert.model_validate(verify_message(data.alert, saved['trusted_custodian_key'], 'skylee.exchange.alert.v1', maximum=32768))
    now = int(time.time())
    if (alert.cohort_id != cohort.cohort_id or alert.cohort_sha256 != digest(saved['cohort']) or
        alert.evaluation_sha256 != digest(evaluation) or alert.contribution_sha256 != evaluation['contribution_sha256'] or
        [str(x) for x in alert.member_ids] != evaluation['member_ids'] or caller.member_id not in alert.member_ids or
        not cohort.created_at <= alert.issued_at <= now + 60 or not now < alert.expires_at <= evaluation['expires_at']):
        raise CryptoError('Alert signature scope, provenance or expiry is invalid')
    ctx.require_valid_until(datetime.fromtimestamp(alert.expires_at, timezone.utc))
    rid = await ctx.store.create('exchange.alert', {'cohort_record_id': str(data.cohort_record_id), 'alert': data.alert},
        parents=[data.cohort_record_id, data.evaluation_record_id], metadata={'opaque_crypto_artifact': True})
    await ctx.crypto_claim('exchange.alert', cohort.cohort_id, digest(data.alert), rid)
    return {'record_id': str(rid), 'verdict': alert.verdict, 'contributors': len(alert.member_ids), 'exact_score_disclosed': False}


def _native_main() -> int:
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    resource.setrlimit(resource.RLIMIT_AS, (1024**3, 1024**3))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    raw = sys.stdin.buffer.read(MAX_NATIVE_INPUT + 1)
    if len(raw) > MAX_NATIVE_INPUT:
        raise CryptoError('Native input limit exceeded')
    request = json.loads(raw)
    cohort = verify_cohort(request['cohort'], request['trusted_custodian_key'], request['public_context'])
    if request['action'] == 'inspect':
        context = _validate_native(_tenseal().context_from(public_context_bytes(request['public_context']), n_threads=1))
        if key_fingerprint(context) != cohort.key_sha256:
            raise CryptoError('Context key fingerprint mismatch')
        result = {'public_only': True, 'parameters': PARAMETERS}
    elif request['action'] == 'evaluate':
        result = evaluate_artifacts(request['cohort'], request['public_context'], request['contributions'],
            trusted_custodian_key=request['trusted_custodian_key'])
    else:
        raise CryptoError('Unknown native worker operation')
    output = canonical(result)
    if len(output) > MAX_NATIVE_OUTPUT:
        raise CryptoError('Native output limit exceeded')
    sys.stdout.buffer.write(output)
    return 0


if __name__ == '__main__':
    if sys.argv[1:] != ['--native']:
        raise SystemExit(2)
    try:
        raise SystemExit(_native_main())
    except Exception:
        raise SystemExit(2)
