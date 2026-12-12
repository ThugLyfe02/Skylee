"""Real optional cryptography plus bounded, owner-scoped protocol regressions.

Only gateway context/storage are contract fixtures. AES-GCM, X25519, Ed25519,
Shamir and (when installed) TenSEAL CKKS execute their actual implementations.
"""
import copy
from datetime import datetime, timezone
import importlib.util
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from skylee.sovereign import threshold_vault as tv
from skylee.sovereign import private_exchange as pe
from skylee.sovereign.provenance import ReceiptSigner


@pytest.fixture(scope='module')
def vault():
    pytest.importorskip('Crypto.Protocol.SecretSharing')
    now = int(time.time())
    owner, authority = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    recovery = X25519PrivateKey.generate()
    encryptors = [X25519PrivateKey.generate() for _ in range(3)]
    signers = [Ed25519PrivateKey.generate() for _ in range(3)]
    recipients = [{'recipient_id': str(uuid4()), 'encryption_key': tv.public_key(e), 'signing_key': tv.public_key(s)}
        for e, s in zip(encryptors, signers)]
    tenant, user = uuid4(), uuid4()
    policy = {'not_before': now, 'expires_at': now + 3600, 'heartbeat_seconds': 120,
        'recovery_public_key': tv.public_key(recovery), 'release_authority_key': tv.public_key(authority)}
    payload = b'private contract\x00\xff\n' * 100
    package = tv.seal_payload(payload, tenant_id=tenant, owner_id=user, recipients=recipients,
        threshold=2, policy=policy, owner_key=owner, now=now)
    body = {'protocol': 'skylee.threshold.release.v1', 'vault_id': package['body']['header']['vault_id'],
        'tenant_id': str(tenant), 'owner_id': str(user), 'package_sha256': tv.digest(package), 'revision': 2,
        'action': 'release', 'issued_at': now, 'not_before': now, 'expires_at': now + 300,
        'recovery_public_key': tv.public_key(recovery), 'nonce': str(uuid4())}
    certificate = tv.sign_release_certificate(body, authority)
    releases = [tv.release_share(package, certificate, trusted_owner_key=tv.public_key(owner),
        trusted_release_key=tv.public_key(authority), recipient_id=UUID(r['recipient_id']), recipient_key=e,
        signing_key=s, now=now) for r, e, s in zip(recipients, encryptors, signers)]
    return SimpleNamespace(**locals())


def recover(vault, releases=None, **kwargs):
    return tv.recover_payload(vault.package, vault.certificate, vault.releases[:2] if releases is None else releases,
        trusted_owner_key=tv.public_key(vault.owner), trusted_release_key=tv.public_key(vault.authority),
        recovery_key=vault.recovery, now=vault.now, **kwargs)


@pytest.mark.parametrize('indices', [(0, 1), (0, 2), (1, 2), (0, 1, 2)])
def test_threshold_real_quorum_roundtrip(vault, indices):
    assert recover(vault, [vault.releases[i] for i in indices]) == vault.payload
    assert vault.payload not in tv.canonical(vault.package)
    assert set(vault.package['body']) == {'protocol', 'header', 'wrapped_key', 'payload', 'shares'}
    assert all(set(part) == {'recipient_id', 'index', 'box'} for part in vault.package['body']['shares'])


@pytest.mark.parametrize('variant', ['insufficient', 'duplicate', 'wrong-index', 'wrong-signer', 'mixed-certificate', 'mixed-vault'])
def test_threshold_quorum_substitution_rejected(vault, variant):
    parts = copy.deepcopy(vault.releases[:2])
    if variant == 'insufficient':
        parts = parts[:1]
    elif variant == 'duplicate':
        parts = [parts[0], parts[0]]
    else:
        body = parts[0]['body']
        if variant == 'wrong-index': body['index'] = 2
        elif variant == 'mixed-certificate': body['certificate_sha256'] = '1' * 64
        elif variant == 'mixed-vault': body['vault_id'] = str(uuid4())
        signer = Ed25519PrivateKey.generate() if variant == 'wrong-signer' else vault.signers[0]
        parts[0] = tv.sign_message(body, signer)
    with pytest.raises(ValueError):
        recover(vault, parts)


def test_threshold_authenticated_bad_share_fails_final_aead(vault):
    parts = copy.deepcopy(vault.releases[:2])
    body = parts[0]['body']
    associated = {k: v for k, v in body.items() if k != 'box'}
    body['box'] = tv.seal_box(b'X' * 32, tv.public_key(vault.recovery), tv.DOMAIN + tv.canonical(associated))
    parts[0] = tv.sign_message(body, vault.signers[0])
    with pytest.raises(tv.CryptoError, match='authentication failed'):
        recover(vault, parts)


@pytest.mark.parametrize('variant', ['owner', 'tenant', 'ciphertext', 'recipient-order', 'signature', 'owner-pin'])
def test_threshold_package_integrity(vault, variant):
    package = copy.deepcopy(vault.package)
    args = {'trusted_owner_key': tv.public_key(vault.owner), 'now': vault.now,
        'tenant_id': vault.tenant, 'owner_id': vault.user}
    if variant == 'owner': args['owner_id'] = uuid4()
    elif variant == 'tenant': args['tenant_id'] = uuid4()
    elif variant == 'owner-pin': args['trusted_owner_key'] = tv.public_key(Ed25519PrivateKey.generate())
    elif variant == 'signature': package['signature'] = tv.b64(b'\x00' * 64)
    elif variant == 'recipient-order':
        package['body']['shares'].reverse()
        package = tv.sign_message(package['body'], vault.owner)
    else:
        package['body']['payload']['ciphertext'] = tv.b64(b'X' * (len(vault.payload) + 16))
    with pytest.raises(ValueError):
        tv.verify_package(package, **args)


@pytest.mark.parametrize('variant', ['early', 'expired', 'too-long', 'wrong-package', 'wrong-owner', 'wrong-recovery', 'wrong-authority'])
def test_threshold_release_certificate_binding(vault, variant):
    body = copy.deepcopy(vault.certificate['body'])
    key = vault.authority
    if variant == 'early': body['not_before'] = vault.now + 10
    elif variant == 'expired': body['expires_at'] = vault.now
    elif variant == 'too-long': body['expires_at'] = vault.now + 901
    elif variant == 'wrong-package': body['package_sha256'] = 'e' * 64
    elif variant == 'wrong-owner': body['owner_id'] = str(uuid4())
    elif variant == 'wrong-recovery': body['recovery_public_key'] = tv.public_key(X25519PrivateKey.generate())
    else: key = Ed25519PrivateKey.generate()
    certificate = tv.sign_release_certificate(body, key)
    with pytest.raises(ValueError):
        tv.verify_release(certificate, vault.package, tv.public_key(vault.owner), tv.public_key(vault.authority), now=vault.now)


def test_threshold_wrong_recipient_and_recovery_keys(vault):
    with pytest.raises(ValueError, match='Custodian keys'):
        tv.release_share(vault.package, vault.certificate, trusted_owner_key=tv.public_key(vault.owner),
            trusted_release_key=tv.public_key(vault.authority), recipient_id=UUID(vault.recipients[0]['recipient_id']),
            recipient_key=X25519PrivateKey.generate(), signing_key=vault.signers[0], now=vault.now)
    with pytest.raises(ValueError, match='Wrong recovery'):
        tv.recover_payload(vault.package, vault.certificate, vault.releases[:2], trusted_owner_key=tv.public_key(vault.owner),
            trusted_release_key=tv.public_key(vault.authority), recovery_key=X25519PrivateKey.generate(), now=vault.now)


def test_threshold_package_expiry_and_distinct_recipient_enrollment(vault):
    with pytest.raises(ValueError, match='not live'):
        tv.verify_package(vault.package, tv.public_key(vault.owner), now=vault.now + 3600)
    recipients = copy.deepcopy(vault.recipients)
    recipients[1]['encryption_key'] = recipients[0]['encryption_key']
    with pytest.raises(ValueError, match='distinct'):
        tv.seal_payload(vault.payload, tenant_id=vault.tenant, owner_id=vault.user, recipients=recipients,
            threshold=2, policy=vault.policy, owner_key=vault.owner, now=vault.now)


@pytest.fixture(scope='module')
def exchange():
    pytest.importorskip('tenseal')
    now = int(time.time())
    keys = [Ed25519PrivateKey.generate() for _ in range(3)]
    members = [{'member_id': str(uuid4()), 'tenant_id': str(uuid4()), 'owner_id': str(uuid4()),
        'diversity_group': f'group-{i}', 'signing_key': tv.public_key(key)} for i, key in enumerate(keys)]
    cohort, public, secret = pe.create_cohort(members=members, custodian_id=UUID(members[0]['member_id']),
        signing_key=keys[0], model_sha256='a' * 64, dimensions=384, expires_at=now + 3600, acknowledged=True, now=now)
    trusted = tv.public_key(keys[0])
    contributions = [pe.encrypt_contribution(cohort, public, trusted_custodian_key=trusted,
        member_id=UUID(members[i]['member_id']), signing_key=key, embedding=[1.0] * 384,
        model_sha256='a' * 64, explicit_release=True, now=now) for i, key in enumerate(keys)]
    evaluation = pe.evaluate_artifacts(cohort, public, contributions, trusted_custodian_key=trusted, now=now)
    alert = pe.finalize_alert(cohort, public, contributions, evaluation, trusted_custodian_key=trusted,
        secret_context=secret, signing_key=keys[0], now=now)
    return SimpleNamespace(**locals())


def test_real_ckks_384_dimensions_and_recomputation(exchange):
    import tenseal as ts
    context = ts.context_from(exchange.secret, n_threads=1)
    result = ts.ckks_vector_from(context, pe.ciphertext_bytes(exchange.evaluation['ciphertext'], 1)).decrypt()[0] / 3
    assert abs(result - 1) < .02
    assert exchange.alert['body']['verdict'] == 'convergent'
    assert exchange.alert['body']['exact_score_disclosed'] is False
    assert 'score' not in exchange.alert['body']
    assert pe.PARAMETER_ID == tuple(context.seal_context().data.key_context_data().parms_id())
    assert tv.canonical(exchange.evaluation) == tv.canonical(pe.evaluate_artifacts(exchange.cohort, exchange.public,
        exchange.contributions, trusted_custodian_key=exchange.trusted, now=exchange.now))


def test_ckks_public_context_has_no_decryption_key(exchange):
    import tenseal as ts
    context = ts.context_from(pe.public_context_bytes(exchange.public), n_threads=1)
    assert not context.has_secret_key()
    with pytest.raises(ValueError):
        ts.ckks_vector_from(context, pe.ciphertext_bytes(exchange.evaluation['ciphertext'], 1)).decrypt()
    assert len(tv.canonical({'cohort': exchange.cohort, 'public_context': exchange.public,
        'trusted_custodian_key': exchange.trusted})) < 8 * 1024 * 1024


@pytest.mark.parametrize('bad', ['private-context', 'private-field-empty', 'oversized', 'duplicate-field', 'noncanonical-varint'])
def test_public_context_admission_rejects_secret_and_malformed(exchange, bad):
    raw = pe.public_context_bytes(exchange.public)
    if bad == 'private-context': raw = exchange.secret
    elif bad == 'private-field-empty': raw += b'\x1a\x00'
    elif bad == 'oversized': raw = b'A' * (pe.MAX_CONTEXT_BYTES + 1)
    elif bad == 'duplicate-field': raw += b'\x0a\x00'
    else: raw = b'\x8a\x00' + raw[1:]
    with pytest.raises(ValueError):
        pe.ImportCohort.model_validate({'cohort': exchange.cohort, 'public_context': tv.b64(raw),
            'trusted_custodian_key': exchange.trusted})


@pytest.mark.parametrize('field,value', [('dimensions', 385), ('model_sha256', 'b' * 64), ('tenant_id', str(uuid4())),
    ('owner_id', str(uuid4())), ('cohort_id', str(uuid4())), ('context_sha256', 'c' * 64),
    ('explicitly_released', False), ('expires_at', 1)])
def test_signed_contribution_binding(exchange, field, value):
    body = copy.deepcopy(exchange.contributions[0]['body'])
    body[field] = value
    contribution = tv.sign_message(body, exchange.keys[0])
    cohort = pe.verify_cohort(exchange.cohort, exchange.trusted, now=exchange.now)
    with pytest.raises(ValueError):
        pe.verify_contribution(contribution, exchange.cohort, cohort, now=exchange.now)


@pytest.mark.parametrize('variant', ['subset', 'duplicate-member', 'duplicate-nonce', 'signature-tamper', 'cipher-tamper'])
def test_encrypted_cohort_requires_all_distinct_signed_releases(exchange, variant):
    contributions = copy.deepcopy(exchange.contributions)
    if variant == 'subset': contributions.pop()
    elif variant == 'duplicate-member': contributions[1] = contributions[0]
    elif variant == 'duplicate-nonce':
        contributions[1]['body']['nonce'] = contributions[0]['body']['nonce']
        contributions[1] = tv.sign_message(contributions[1]['body'], exchange.keys[1])
    elif variant == 'signature-tamper': contributions[0]['signature'] = tv.b64(b'\x00' * 64)
    else: contributions[0]['body']['ciphertext'] = contributions[1]['body']['ciphertext']
    with pytest.raises(ValueError):
        pe.evaluate_artifacts(exchange.cohort, exchange.public, contributions,
            trusted_custodian_key=exchange.trusted, now=exchange.now)


def test_cohort_diversity_and_distinct_identity_policy(exchange):
    body = copy.deepcopy(exchange.cohort['body'])
    body['members'][1]['diversity_group'] = body['members'][0]['diversity_group']
    with pytest.raises(ValueError, match='diversity'):
        pe.Cohort.model_validate(body)
    body = copy.deepcopy(exchange.cohort['body'])
    body['members'][1]['owner_id'] = body['members'][0]['owner_id']
    body['members'][1]['tenant_id'] = body['members'][0]['tenant_id']
    with pytest.raises(ValueError, match='distinct'):
        pe.Cohort.model_validate(body)


@pytest.mark.parametrize('variant', ['no-consent', 'nan', 'zero', 'wrong-model', 'wrong-signer'])
def test_client_contribution_requires_explicit_release_and_valid_input(exchange, variant):
    kwargs = {'trusted_custodian_key': exchange.trusted, 'member_id': UUID(exchange.members[0]['member_id']),
        'signing_key': exchange.keys[0], 'embedding': [1.] * 384, 'model_sha256': 'a' * 64,
        'explicit_release': True, 'now': exchange.now}
    if variant == 'no-consent': kwargs['explicit_release'] = False
    elif variant == 'nan': kwargs['embedding'][0] = float('nan')
    elif variant == 'zero': kwargs['embedding'] = [0.] * 384
    elif variant == 'wrong-model': kwargs['model_sha256'] = 'b' * 64
    else: kwargs['signing_key'] = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError):
        pe.encrypt_contribution(exchange.cohort, exchange.public, **kwargs)


def test_finalization_recomputes_before_private_deserialization(exchange):
    altered = dict(exchange.evaluation, pair_count=4)
    with pytest.raises(ValueError, match='prescribed'):
        pe.finalize_alert(exchange.cohort, exchange.public, exchange.contributions, altered,
            trusted_custodian_key=exchange.trusted, secret_context=b'invalid private data',
            signing_key=exchange.keys[0], now=exchange.now)
    with pytest.raises(ValueError, match='custodian'):
        pe.finalize_alert(exchange.cohort, exchange.public, exchange.contributions, exchange.evaluation,
            trusted_custodian_key=exchange.trusted, secret_context=exchange.secret,
            signing_key=exchange.keys[1], now=exchange.now)


def test_native_context_rejects_different_coefficient_parameters(exchange):
    import tenseal as ts
    context = ts.context(ts.SCHEME_TYPE.CKKS, 4096, coeff_mod_bit_sizes=[35, 28, 35], n_threads=1)
    context.global_scale = 2**29
    context.generate_galois_keys()
    with pytest.raises(ValueError, match='fixed CKKS policy'):
        pe._validate_native(context, secret=True)


@pytest.mark.asyncio
async def test_native_public_worker_real_evaluation(exchange):
    request = {'action': 'evaluate', 'cohort': exchange.cohort, 'public_context': exchange.public,
        'contributions': exchange.contributions, 'trusted_custodian_key': exchange.trusted}
    result = await pe.native_worker(request)
    assert result == exchange.evaluation
    request['public_context'] = tv.b64(exchange.secret)
    with pytest.raises(ValueError, match='rejected'):
        await pe.native_worker(request)


class Store:
    """Test-only owner-checking storage contract; no cryptographic replacements."""
    def __init__(self, ctx):
        self.ctx, self.records, self.created, self.reads, self.descriptions = ctx, {}, [], [], []
    async def describe(self, rid, kind=None):
        record = self.records[str(rid)]
        self.descriptions.append(str(rid))
        if record['owner'] != self.ctx.owner or record['tenant'] != self.ctx.tenant:
            raise PermissionError('Foreign source')
        if kind is not None and record['kind'] != kind: raise ValueError('Wrong record kind')
        raw = tv.canonical({'payload': record['payload'], 'metadata': record.get('metadata', {})})
        return {'id': str(rid), 'kind': record['kind'], 'parents': record.get('parents', []),
            'metadata': {'encrypted_bytes': 4*((len(raw)+2)//3)+400}, 'content_hash': __import__('hashlib').sha256(raw).hexdigest()}
    async def get(self, rid, kind=None):
        self.reads.append(str(rid))
        record = self.records[str(rid)]
        if record['owner'] != self.ctx.owner or record['tenant'] != self.ctx.tenant:
            raise PermissionError('Foreign source')
        if kind is not None and record['kind'] != kind: raise ValueError('Wrong record kind')
        return record
    async def create(self, kind, payload, parents=None, metadata=None):
        for parent in parents or []: await self.get(parent)
        rid = uuid4()
        self.records[str(rid)] = {'id': str(rid), 'kind': kind, 'payload': payload, 'parents': [str(p) for p in parents or []],
            'metadata': metadata or {}, 'owner': self.ctx.owner, 'tenant': self.ctx.tenant}
        self.created.append(self.records[str(rid)])
        return rid


def context(tenant, owner):
    ctx = SimpleNamespace(tenant=tenant, owner=owner, calls=[], claims=set(),
        deadlines=[],
        settings=SimpleNamespace(crypto_worker_enabled=True, mode='local', master=tv.b64(os.urandom(32))))
    ctx.store = Store(ctx)
    async def consent(scope): ctx.calls.append(('consent', scope))
    def deadline(value):
        if value <= datetime.now(timezone.utc): raise ValueError('Expired publication window')
        ctx.deadlines.append(value)
    async def claim(namespace, nonce, digest, record_id):
        key = (namespace, nonce)
        if key in ctx.claims: raise ValueError('Replay')
        ctx.claims.add(key)
    async def register(vault_id, record_id, package_hash, policy):
        ctx.calls.append(('register', vault_id, record_id, package_hash, policy))
        return {'vault_id': str(vault_id), 'state': 'armed', 'revision': 1}
    async def transition(vault_id, expected_revision, action, parameters):
        ctx.calls.append(('transition', vault_id, expected_revision, action, parameters))
        return {'vault_id': str(vault_id), 'state': action}
    ctx.require_consent, ctx.crypto_claim = consent, claim
    ctx.require_valid_until = deadline
    ctx.threshold_register, ctx.threshold_transition = register, transition
    return ctx


@pytest.mark.asyncio
async def test_exchange_owner_scoping_replay_and_complete_workflow(exchange):
    member = exchange.members[0]
    ctx = context(UUID(member['tenant_id']), UUID(member['owner_id']))
    imported = await pe.perform(ctx, 'exchange.import_cohort', {'cohort': exchange.cohort,
        'public_context': exchange.public, 'trusted_custodian_key': exchange.trusted})
    cid = imported['record_id']
    contribution_ids = []
    for item in exchange.contributions:
        result = await pe.perform(ctx, 'exchange.import_contribution', {'cohort_record_id': cid, 'contribution': item})
        contribution_ids.append(result['record_id'])
    result = await pe.perform(ctx, 'exchange.evaluate', {'cohort_record_id': cid, 'contribution_record_ids': contribution_ids})
    finalized = await pe.perform(ctx, 'exchange.finalize_alert', {'cohort_record_id': cid,
        'evaluation_record_id': result['record_id'], 'alert': exchange.alert})
    assert finalized['verdict'] == 'convergent'
    assert len(ctx.deadlines) >= 12
    assert all(item['metadata'].get('opaque_crypto_artifact') for item in ctx.store.created)
    with pytest.raises(ValueError, match='Replay'):
        await pe.perform(ctx, 'exchange.import_contribution', {'cohort_record_id': cid, 'contribution': exchange.contributions[0]})
    ctx.owner = uuid4()
    with pytest.raises(PermissionError):
        await pe.perform(ctx, 'exchange.evaluate', {'cohort_record_id': cid, 'contribution_record_ids': contribution_ids})


@pytest.mark.asyncio
async def test_exchange_no_foreign_source_lineage_and_disabled_worker(exchange):
    ctx = context(UUID(exchange.members[0]['tenant_id']), UUID(exchange.members[0]['owner_id']))
    cid = await ctx.store.create('exchange.cohort', {'cohort': exchange.cohort, 'public_context': exchange.public,
        'trusted_custodian_key': exchange.trusted})
    with pytest.raises(PermissionError, match='own contributions'):
        await pe.perform(ctx, 'exchange.import_contribution', {'cohort_record_id': str(cid),
            'contribution': exchange.contributions[1], 'source_ids': [str(uuid4())]})
    ctx.settings.crypto_worker_enabled = False
    with pytest.raises(ValueError, match='explicitly enabled'):
        await pe.perform(ctx, 'exchange.import_cohort', {'cohort': exchange.cohort,
            'public_context': exchange.public, 'trusted_custodian_key': exchange.trusted})


@pytest.mark.asyncio
async def test_crypto_reader_limits_before_decryption_and_checks_commitment(exchange):
    ctx = context(uuid4(), uuid4())
    rid = await ctx.store.create('exchange.cohort', {'cohort': exchange.cohort, 'public_context': exchange.public,
        'trusted_custodian_key': exchange.trusted})
    describe = ctx.store.describe
    async def oversized(record_id, kind):
        value = await describe(record_id, kind)
        value['metadata']['encrypted_bytes'] = 20 * 1024 * 1024
        return value
    ctx.store.describe = oversized
    with pytest.raises(ValueError, match='budget'):
        await pe.CryptoReader(ctx).get(rid, 'exchange.cohort')
    assert ctx.store.reads == []
    async def bad_digest(record_id, kind):
        value = await describe(record_id, kind)
        value['content_hash'] = '0' * 64
        return value
    ctx.store.describe = bad_digest
    with pytest.raises(ValueError, match='committed'):
        await pe.CryptoReader(ctx).get(rid, 'exchange.cohort')


@pytest.mark.asyncio
async def test_expiry_after_native_work_prevents_record_creation(exchange, monkeypatch):
    ctx = context(UUID(exchange.members[0]['tenant_id']), UUID(exchange.members[0]['owner_id']))
    cid = await ctx.store.create('exchange.cohort', {'cohort': exchange.cohort, 'public_context': exchange.public,
        'trusted_custodian_key': exchange.trusted})
    record_ids = [await ctx.store.create('exchange.contribution', {'cohort_record_id': str(cid), 'contribution': item})
        for item in exchange.contributions]
    completed = False
    async def transport_fixture(request):
        nonlocal completed
        completed = True
        return exchange.evaluation
    def deadline(value):
        if completed: raise ValueError('Expired publication window')
    ctx.require_valid_until = deadline
    monkeypatch.setattr(pe, 'native_worker', transport_fixture)
    with pytest.raises(ValueError, match='Expired publication'):
        await pe.perform(ctx, 'exchange.evaluate', {'cohort_record_id': str(cid),
            'contribution_record_ids': [str(rid) for rid in record_ids]})
    assert all(record['kind'] != 'exchange.evaluation' for record in ctx.store.created)


@pytest.mark.asyncio
async def test_threshold_registration_scope_receipt_pin_and_cancel_after_withdrawal(vault):
    ctx = context(vault.tenant, vault.user)
    policy = dict(vault.policy, release_authority_key=ReceiptSigner(ctx.settings).public)
    package = tv.seal_payload(vault.payload, tenant_id=ctx.tenant, owner_id=ctx.owner, recipients=vault.recipients,
        threshold=2, policy=policy, owner_key=vault.owner, now=vault.now)
    result = await tv.perform(ctx, 'threshold.register', {'package': package, 'trusted_owner_key': tv.public_key(vault.owner)})
    assert result['server_has_plaintext_shares'] is False
    assert ctx.store.created[-1]['metadata']['opaque_crypto_artifact']
    with pytest.raises(ValueError, match='deployment'):
        await tv.perform(ctx, 'threshold.register', {'package': vault.package, 'trusted_owner_key': tv.public_key(vault.owner)})
    ctx.owner = uuid4()
    with pytest.raises(ValueError, match='authorized identity'):
        await tv.perform(ctx, 'threshold.register', {'package': package, 'trusted_owner_key': tv.public_key(vault.owner)})
    async def withdrawn(scope): raise PermissionError('Consent withdrawn')
    ctx.require_consent = withdrawn
    result = await tv.perform(ctx, 'threshold.cancel', {'vault_id': result['vault_id'], 'expected_revision': 1})
    assert result['state'] == 'cancel'


@pytest.fixture(scope='module')
def client_modules():
    scripts = Path(__file__).resolve().parents[1] / 'scripts'
    sys.path.insert(0, str(scripts))
    modules = []
    for name in ('threshold_vault', 'private_exchange'):
        spec = importlib.util.spec_from_file_location('v4_client_' + name, scripts / (name + '.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        modules.append(module)
    return modules


def test_client_password_encryption_no_overwrite_and_symlink_rejection(tmp_path, client_modules, exchange):
    client, private = client_modules
    protected = private.protect_context(exchange.secret, b'correct-private-password', exchange.cohort)
    assert private.unlock_context(protected, b'correct-private-password', exchange.cohort) == exchange.secret
    with pytest.raises(ValueError, match='authentication'):
        private.unlock_context(protected, b'incorrect-private-password', exchange.cohort)
    path = tmp_path / 'artifact'
    client.write_new(str(path), b'original')
    with pytest.raises(FileExistsError): client.write_new(str(path), b'replace')
    assert path.read_bytes() == b'original'
    link = tmp_path / 'link'
    link.symlink_to(path)
    with pytest.raises(OSError): client.read_bytes(str(link), 4096)
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    private.reserve_finalization(str(state), exchange.cohort, exchange.evaluation)
    with pytest.raises(FileExistsError): private.reserve_finalization(str(state), exchange.cohort, exchange.evaluation)


def test_threshold_cli_encrypted_key_and_recovery(tmp_path, client_modules, vault, capsys):
    from cryptography.hazmat.primitives import serialization
    client, _ = client_modules
    password_file = tmp_path / 'passphrase'
    client.write_new(str(password_file), b'a-long-local-test-passphrase\n')
    private_file, public_file = tmp_path / 'new.pem', tmp_path / 'new-public.json'
    assert client.main(['keygen', '--kind', 'ed25519', '--password-file', str(password_file),
        '--private-out', str(private_file), '--public-out', str(public_file)]) == 0
    assert b'ENCRYPTED PRIVATE KEY' in private_file.read_bytes()
    assert isinstance(client.load_key(str(private_file), str(password_file), Ed25519PrivateKey), Ed25519PrivateKey)
    recovery_file = tmp_path / 'recovery.pem'
    client.write_new(str(recovery_file), vault.recovery.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(client.password(str(password_file)))))
    paths = {}
    for name, data in [('package', vault.package), ('certificate', vault.certificate),
        ('owner-public', {'public_key': tv.public_key(vault.owner)}), ('authority-public', {'public_key': tv.public_key(vault.authority)}),
        ('share-1', vault.releases[0]), ('share-2', vault.releases[1])]:
        paths[name] = str(tmp_path / (name + '.json'))
        client.write_new(paths[name], tv.canonical(data))
    output = tmp_path / 'recovered.bin'
    assert client.main(['recover', '--package', paths['package'], '--trusted-owner-key', paths['owner-public'],
        '--certificate', paths['certificate'], '--trusted-release-key', paths['authority-public'], '--password-file', str(password_file),
        '--recovery-key', str(recovery_file), '--shares', paths['share-1'], paths['share-2'], '--output', str(output), '--expected-revision', '2']) == 0
    assert output.read_bytes() == vault.payload
    assert 'private contract' not in capsys.readouterr().out


def test_threshold_release_expected_revision(vault):
    tv.verify_release(vault.certificate, vault.package, tv.public_key(vault.owner), tv.public_key(vault.authority),
        now=vault.now, expected_revision=2)
    with pytest.raises(ValueError, match='revision'):
        tv.verify_release(vault.certificate, vault.package, tv.public_key(vault.owner), tv.public_key(vault.authority),
            now=vault.now, expected_revision=3)


def test_client_duplicate_json_and_unsafe_private_permissions(tmp_path, client_modules):
    client, _ = client_modules
    bad = tmp_path / 'input.json'
    bad.write_text('{"x":1,"x":2}')
    with pytest.raises(ValueError, match='Duplicate'): client.read_json(str(bad))
    bad.write_text('{"x":NaN}')
    with pytest.raises(ValueError, match='Non-finite'): client.read_json(str(bad))
    bad.chmod(0o644)
    with pytest.raises(ValueError, match='mode 0600'): client.read_bytes(str(bad), 1024, private=True)


def test_private_exchange_cli_complete_real_ceremony(tmp_path, client_modules, exchange, capsys):
    from cryptography.hazmat.primitives import serialization
    client, private = client_modules
    def save(name, data):
        path = tmp_path / name
        client.write_new(str(path), data)
        return str(path)
    password_file = save('password', b'local-test-ceremony-passphrase')
    signer_paths = [save(f'key-{i}.pem', key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(client.password(password_file)))) for i, key in enumerate(exchange.keys)]
    members_file = save('members.json', tv.canonical(exchange.members))
    trusted_file = save('custodian-public.json', tv.canonical({'public_key': exchange.trusted}))
    cohort_file, public_file, secret_file, import_file = [str(tmp_path / name) for name in
        ('cohort.json', 'public.json', 'private.enc.json', 'api-import.json')]
    assert private.main(['create-cohort', '--members', members_file, '--custodian', exchange.members[0]['member_id'],
        '--signing-key', signer_paths[0], '--password-file', password_file, '--model-sha256', 'a' * 64,
        '--dimensions', '8', '--expires-at', str(int(time.time()) + 1800), '--acknowledge-trusted-client-research',
        '--manifest-out', cohort_file, '--public-context-out', public_file, '--private-context-out', secret_file,
        '--api-import-out', import_file]) == 0
    pe.ImportCohort.model_validate(client.read_json(import_file, 9 * 1024 * 1024))
    common = ['--cohort', cohort_file, '--public-context', public_file, '--trusted-custodian-key', trusted_file]
    embedding_file = save('embedding.json', tv.canonical([1.] * 8))
    contribution_files = []
    for i in range(3):
        contribution_file = str(tmp_path / f'contribution-{i}.json')
        assert private.main(['contribute', *common, '--member', exchange.members[i]['member_id'], '--signing-key', signer_paths[i],
            '--password-file', password_file, '--embedding', embedding_file, '--model-sha256', 'a' * 64,
            '--release', '--output', contribution_file]) == 0
        contribution_files.append(contribution_file)
    evaluation_file = str(tmp_path / 'evaluation.json')
    assert private.main(['evaluate', *common, '--contributions', *contribution_files, '--output', evaluation_file]) == 0
    state = tmp_path / 'finalizations'
    state.mkdir(mode=0o700)
    alert_file = str(tmp_path / 'alert.json')
    assert private.main(['finalize', *common, '--contributions', *contribution_files, '--evaluation', evaluation_file,
        '--private-context', secret_file, '--signing-key', signer_paths[0], '--password-file', password_file,
        '--state-directory', str(state), '--output', alert_file]) == 0
    assert client.read_json(alert_file)['body']['verdict'] == 'convergent'
    assert 'ciphertext' not in capsys.readouterr().out
