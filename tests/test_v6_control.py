"""V6 exact-oracle, cryptographic and authorization checks.

Only store, provider and consent I/O use explicit fixtures. Real crypto,
numeric algorithms, source replay and handler code execute here. Real SQL is
qualified separately; these tests do not claim microphone, GPU or Redis runtime.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from fractions import Fraction
from itertools import permutations
import json
import math
import os
from types import SimpleNamespace
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
import pytest

from skylee.config import Provider
from skylee.crypto import b64
from skylee.sovereign import artifact_apps, compute_economics as compute, credentials as cred
from skylee.sovereign import extraction_shield as shield, portable, royalties, service
from skylee.sovereign.documents import canonical
from skylee.sovereign.frontier_common import Sources
from skylee.sovereign.provenance import ReceiptSigner
from skylee.sovereign.store import RecordUnavailable
from test_v5_decision import context, quote
from test_v5_workflow_review import artifact_definition


REVISION = "sha256:"+"a"*64


def ctx():
    c = context()
    c.settings = SimpleNamespace(mode="local", master=b64(os.urandom(32)), royalty_policies=[],
        providers=[Provider(name="local-a", kind="local", base_url="http://ollama:11434/v1", model="test", tier=2, revision=REVISION)],
        chat_refill_per_minute=60, chat_burst=10)
    c.pending_effects = []; c.deadlines = []
    def deadline(value):
        if value.tzinfo is None or value <= datetime.now(timezone.utc):
            raise ValueError("expired")
        c.deadlines.append(value)
    c.require_valid_until = deadline
    async def claim(*args):
        c.pending_effects.append(("crypto_claim", *args))
    c.crypto_claim = claim
    return c


def raw_private(key):
    return key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def public(key):
    return b64(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def game(n=3, values=None):
    c = ctx(); source = quote(c)
    if values is None:
        values = {mask: 7+sum((i+1)*3 for i in range(n) if mask & (1 << i)) + (9 if mask == (1 << n)-1 else 0) for mask in range(1 << n)}
    request = royalties.Value(outcome_id=uuid4(), contribution_ids=[uuid4() for _ in range(n)],
        measurements=[royalties.Measurement(coalition=[i for i in range(n) if mask & (1 << i)], value=value, evidence=source) for mask, value in values.items()],
        metric="Synthetic held-out score", evaluation_protocol="Explicit deterministic finite game supplied for tests", owner_reviewed=True)
    return request, values


@pytest.mark.parametrize("n", range(1, 7))
def test_shapley_matches_independent_permutation_marginals(n):
    request, values = game(n)
    shares, _ = royalties.finite_values(request)
    sums = [Fraction(0) for _ in range(n)]; orders = list(permutations(range(n)))
    for order in orders:
        coalition = 0
        for i in order:
            new = coalition | (1 << i)
            sums[i] += values[new]-values[coalition]; coalition = new
    assert shares == [total/len(orders) for total in sums]
    assert sum(shares) == values[(1 << n)-1]-values[0]


def test_negative_shares_and_integer_credit_conservation():
    request, _ = game(2, {0: 0, 1: 10, 2: -2, 3: 8})
    shares, _ = royalties.finite_values(request)
    assert shares == [10, -2]
    assert royalties.allocate(shares, 11) == [11, 0]
    assert royalties.allocate([Fraction(1), Fraction(1), Fraction(1)], 11) == [4, 4, 3]
    for amount in range(1, 500):
        assert sum(royalties.allocate([Fraction(1, 7), Fraction(2, 3), Fraction(19, 17)], amount)) == amount
    with pytest.raises(ValueError):
        royalties.allocate([-1, 0], 100)


def test_incomplete_duplicate_unreviewed_coalitions_are_rejected():
    request, _ = game()
    for measurements in (request.measurements[:-1], request.measurements+[request.measurements[0]]):
        altered = request.model_copy(update={"measurements": measurements})
        with pytest.raises(ValueError):
            royalties.finite_values(altered)
    with pytest.raises(ValueError):
        royalties.finite_values(request.model_copy(update={"owner_reviewed": False}))


def test_operator_pools_are_owner_scoped_and_expire():
    c = ctx()
    pool = royalties.PoolPolicy(id=uuid4(), tenant_id=c.tenant, owner_id=c.owner, budget_credits=100,
        max_award_credits=10, expires_at=datetime.now(timezone.utc)+timedelta(hours=1), purpose="Synthetic noncash test budget")
    c.settings.royalty_policies = [pool]
    assert royalties.enrolled(c, pool.id) == pool
    c.owner = uuid4()
    with pytest.raises(PermissionError): royalties.enrolled(c, pool.id)
    c.owner = pool.owner_id
    c.settings.royalty_policies = [pool.model_copy(update={"expires_at": datetime.now(timezone.utc)-timedelta(seconds=1)})]
    with pytest.raises(PermissionError): royalties.enrolled(c, pool.id)


def package_fixture():
    c = ctx(); receiver = X25519PrivateKey.generate(); signer = Ed25519PrivateKey.generate(); authority = ReceiptSigner(c.settings)
    snapshot = {"version": portable.VERSION, "snapshot_id": str(uuid4()), "items": [{"id": "test", "text": "Exact private α data"}]}
    package = portable.encrypt_snapshot(snapshot, public(receiver), public(signer), authority)
    return c, receiver, signer, authority, snapshot, package


def test_portable_real_crypto_round_trip_nondeterminism_and_key_separation():
    c, receiver, signer, authority, snapshot, package = package_fixture()
    assert portable.decrypt_snapshot(package, raw_private(receiver), authority.public) == snapshot
    second = portable.encrypt_snapshot(snapshot, public(receiver), public(signer), authority)
    assert package["ciphertext"] != second["ciphertext"]
    assert "Exact private" not in json.dumps(package)
    with pytest.raises(ValueError):
        portable.decrypt_snapshot(package, raw_private(X25519PrivateKey.generate()), authority.public)
    with pytest.raises(ValueError):
        portable.decrypt_snapshot(package, raw_private(receiver), public(Ed25519PrivateKey.generate()))


@pytest.mark.parametrize("field", ["ciphertext", "salt", "nonce", "recipient_public_key", "snapshot_id", "device_signing_public_key"])
def test_portable_tampering_is_detected(field):
    _, receiver, _, authority, _, package = package_fixture()
    mutated = deepcopy(package)
    target = mutated if field == "ciphertext" else mutated["header"]
    value = target[field]; target[field] = ("A" if value[0] != "A" else "B")+value[1:]
    with pytest.raises((ValueError, InvalidTag)):
        portable.decrypt_snapshot(mutated, raw_private(receiver), authority.public)


def test_portable_three_way_merges_and_explicit_conflicts():
    base = "a\nb\nc\n"
    assert portable.merge_text(base, "A\nb\nc\n", "a\nb\nC\n") == {"status": "merged_nonoverlapping", "text": "A\nb\nC\n", "conflicts": []}
    conflict = portable.merge_text(base, "A\nb\nc\n", "other\nb\nc\n")
    assert conflict["status"] == "conflict" and conflict["base"] == base
    assert portable.merge_text(base, base, "offline")["text"] == "offline"
    assert portable.merge_text(base, "server", base)["text"] == "server"
    assert portable.merge_text(base, "same", "same")["text"] == "same"
    with pytest.raises(ValueError): portable.merge_text("a\n"*401, "x", "y")


@pytest.mark.asyncio
async def test_portable_source_binding_signed_return_and_withdrawal():
    c = ctx(); q = quote(c, "a\nb\nc\n"); receiver = X25519PrivateKey.generate(); device = Ed25519PrivateKey.generate()
    result = await portable.perform(c, "portable.seal", {"title": "Synthetic private context", "sources": [q.model_dump(mode="json")],
        "recipient_public_key": public(receiver), "device_signing_public_key": public(device), "owner_approved_export": True})
    snapshot = portable.decrypt_snapshot(result["package"], raw_private(receiver), ReceiptSigner(c.settings).public)
    item = snapshot["items"][0]
    delta = {"version": portable.VERSION, "package_sha256": result["package_sha256"], "snapshot_id": snapshot["snapshot_id"],
        "changes": [{"item_id": item["id"], "base_sha256": item["base_sha256"], "text": "a\nb\nC\n"}]}
    payload = {"package_id": result["record_id"], "delta": delta, "signature": b64(device.sign(canonical(delta))),
        "current_sources": [{"item_id": item["id"], "evidence": q.model_dump(mode="json")}], "owner_reviewed_current_bindings": True}
    merged = await portable.perform(c, "portable.merge", payload)
    assert merged["overwritten_sources"] == 0 and merged["notes"][0]["text"] == "a\nb\nC\n"
    assert c.pending_effects[-1][0:2] == ("crypto_claim", "portable.delta")
    wrong = deepcopy(payload); wrong["delta"]["changes"][0]["text"] = "tampered"
    with pytest.raises(ValueError, match="Invalid offline delta signature"): await portable.perform(c, "portable.merge", wrong)
    c.store.withdrawn.add(q.source_id)
    with pytest.raises(RecordUnavailable): await portable.perform(c, "portable.merge", payload)


@pytest.mark.asyncio
async def test_secret_artifacts_are_unavailable_as_model_evidence():
    c = ctx()
    for kind in ("portable.package", "credential.private"):
        identifier = c.store.add(kind, {"text": "private material"})
        with pytest.raises(ValueError): await Sources(c).get(identifier)


async def certificate_fixture():
    c = ctx(); q = quote(c)
    compiled = await artifact_apps.perform(c, "artifact.compile", artifact_definition(q))
    result = await artifact_apps.perform(c, "artifact.evaluate", {"artifact_id": compiled["record_id"], "artifact_sha256": compiled["artifact_sha256"], "values": {"x": 1, "y": 2}})
    from skylee.sovereign.discovery import Computation, analysis_context
    summary = await analysis_context(c, Computation(record_id=result["record_id"], family="artifact"))
    # Observe the real artifact adapter's numeric contract, without replacing it.
    assert summary["result"]["outputs"]["total"] == 3
    issued = await cred.perform(c, "credential.issue", {"computations": [{"record_id": result["record_id"], "family": "artifact"}],
        "assertions": [{"id": "total", "label": "Declared total equals three", "computation_index": 0, "pointer": "/result/outputs/total", "comparison": "equal", "expected": 3}],
        "audience": "synthetic-reviewer", "title": "Synthetic numerical checks", "expires_in_hours": 1, "owner_approved_disclosure": True})
    return c, q, issued


@pytest.mark.asyncio
async def test_credentials_use_real_replay_signatures_membership_and_pinned_audience():
    c, q, issued = await certificate_fixture()
    certificate = issued["certificate"]; key = ReceiptSigner(c.settings).public
    verified = cred.verify_certificate(certificate, key, "synthetic-reviewer")
    assert verified["passed"] == 1 and verified["assurance"]["zero_knowledge_execution_proof"] is False
    disclosed = await cred.perform(c, "credential.disclose", {"credential_id": issued["record_id"],
        "credential_sha256": issued["payload_sha256"], "assertion_ids": ["total"], "owner_approved_disclosure": True})
    assert cred.verify_certificate(certificate, key, "synthetic-reviewer", disclosed["disclosures"])["disclosed_indices"] == [0]
    wrong = deepcopy(disclosed["disclosures"]); wrong[0]["value"]["observed"] = 4
    with pytest.raises(ValueError): cred.verify_certificate(certificate, key, "synthetic-reviewer", wrong)
    with pytest.raises(ValueError): cred.verify_certificate(certificate, key, "different-reviewer")
    with pytest.raises(ValueError): cred.verify_certificate(certificate, key, "synthetic-reviewer", now=datetime.now(timezone.utc)+timedelta(days=1))
    mutated = deepcopy(certificate); mutated["claims"]["passed"] = 140
    with pytest.raises(ValueError, match="Invalid credential signature"): cred.verify_certificate(mutated, key, "synthetic-reviewer")
    c.store.withdrawn.add(q.source_id)
    with pytest.raises(RecordUnavailable):
        await cred.perform(c, "credential.disclose", {"credential_id": issued["record_id"], "credential_sha256": issued["payload_sha256"], "assertion_ids": ["total"], "owner_approved_disclosure": True})


@pytest.mark.parametrize("n", [1, 2, 3, 7, 16, 31, 32])
def test_merkle_disclosure_paths_cover_odd_and_even_trees(n):
    values = [{"public": {"id": str(i)}, "value": i} for i in range(n)]
    salts = [os.urandom(32) for _ in values]
    digests = [cred.leaf(i, salt, value) for i, (salt, value) in enumerate(zip(salts, values))]
    layers = cred.tree(digests)
    for index, digest in enumerate(digests):
        cursor = index
        for encoded in cred.proof_for(layers, index):
            import hashlib
            sibling = bytes.fromhex(encoded)
            digest = hashlib.sha256(b"skylee-v6-credential-node\x00"+(sibling+digest if cursor % 2 else digest+sibling)).digest()
            cursor //= 2
        assert digest == layers[-1][0]


def offer(c, **changes):
    now = datetime.now(timezone.utc)
    return compute.Offer(provider="local-a", model_revision=REVISION, observed_at=now-timedelta(seconds=1), expires_at=now+timedelta(minutes=5),
        output_tokens_per_second=100, measured_ttft_seconds=1, price_micros_per_hour=3600, preemptions_per_hour=0,
        checkpoint_seconds=.05, min_checkpoint_interval_seconds=1, evidence=quote(c), **changes)


def test_checkpoint_expectations_match_geometric_restart_oracle():
    c = ctx(); o = offer(c)
    result = compute.estimate(o, 100, False)
    assert result["expected_seconds"] == 2 and result["expected_cost_micros"] == 2
    # For independent exponential failures: conditional failure/success duration
    # integrated over one segment, then sum the geometric number of attempts.
    rate, duration = .03, 8
    success = math.exp(-rate*duration)
    conditional_failure = 1/rate - duration*success/(1-success)
    expected = duration + (1-success)/success*conditional_failure
    assert compute.interrupted_segment(duration, rate) == pytest.approx(expected)
    o = o.model_copy(update={"preemptions_per_hour": 100, "output_tokens_per_second": 1})
    assert compute.estimate(o, 100, True)["expected_seconds"] < compute.estimate(o, 100, False)["expected_seconds"]


@pytest.mark.asyncio
async def test_compute_plans_require_current_registered_revision_sources_and_deadline():
    c = ctx(); q = quote(c); o = offer(c)
    request = {"prompt": q.model_dump(mode="json"), "offers": [o.model_dump(mode="json")], "max_output_tokens": 100,
        "max_expected_cost_micros": 100, "max_expected_seconds": 10, "owner_reviewed_measurements": True}
    plan = await compute.perform(c, "compute.plan", request)
    assert plan["result"]["selected"]["provider"] == "local-a" and c.deadlines
    assert (await compute.analysis_context(c, plan["record_id"]))["result"] == plan["result"]
    c.settings.providers[0] = c.settings.providers[0].model_copy(update={"revision": "sha256:"+"b"*64})
    with pytest.raises(ValueError): await compute.analysis_context(c, plan["record_id"])
    bad = deepcopy(request); bad["offers"][0]["expires_at"] = (datetime.now(timezone.utc)-timedelta(seconds=.5)).isoformat()
    with pytest.raises(ValueError): await compute.perform(c, "compute.plan", bad)


def test_kv_compatibility_never_authorizes_actual_transfer():
    c = ctx(); q = quote(c)
    data = dict(provider="local-a", model_revision=REVISION, tokenizer_sha256="1"*64,
        architecture_sha256="2"*64, context_sha256="3"*64, kv_dtype="fp16", engine_version="synthetic-runtime", evidence=q)
    source = compute.Checkpoint(**data)
    assert compute.compatible(source, source)["metadata_compatible"] is True
    assert compute.compatible(source, source)["transfer_authorized"] is False
    other = source.model_copy(update={"kv_dtype": "bf16"})
    assert compute.compatible(source, other)["mismatched_fields"] == ["kv_dtype"]


def profile(c):
    q = quote(c)
    train = [shield.Observation(group=f"train-{i}", values=[float(i), float((i*i) % 7)], evidence=q) for i in range(24)]
    calibration = [shield.Observation(group=f"cal-{i}", values=[i+.3, float((i*i) % 9)+.3], evidence=q) for i in range(24)]
    return shield.Fit(features=["rate", "repeat_fraction"], training=train, calibration=calibration, false_alarm_fraction=.1,
        covariance_shrinkage=.2, owner_reviewed_features=True)


@pytest.mark.asyncio
async def test_shield_statistic_replay_outlier_review_and_no_automatic_ban():
    c = ctx(); definition = profile(c)
    fitted = await shield.perform(c, "shield.fit", definition.model_dump(mode="json"))
    observation = shield.Observation(group="fresh", values=[10000, -10000], evidence=quote(c))
    result = await shield.perform(c, "shield.assess", {"profile_id": fitted["record_id"], "profile_sha256": fitted["payload_sha256"], "observation": observation.model_dump(mode="json")})
    assert result["result"]["distribution_shift_flag"] and result["result"]["action"] == "review_only"
    assert (await shield.analysis_context(c, result["record_id"]))["result"] == result["result"]
    reused = definition.model_copy(update={"calibration": definition.training})
    with pytest.raises(ValueError): shield.fit(reused)


@pytest.mark.asyncio
async def test_actual_admission_calls_only_bounded_owner_key_and_propagates_failure():
    class RedisIO:
        async def eval(self, script, count, key, rate, burst):
            assert script == shield.TOKEN_BUCKET and count == 1 and key == "shield:{tenant}:owner:owner"
            assert (rate, burst) == (60, 10)
            return [0, 1401]
    assert await shield.admit(RedisIO(), "tenant", "owner", 60, 10) == {"allowed": False, "retry_after_seconds": 2}
    class Down:
        async def eval(self, *_): raise ConnectionError("controlled IO outage")
    with pytest.raises(ConnectionError): await shield.admit(Down(), "tenant", "owner", 60, 10)


def test_registered_v6_families_and_api_contracts_are_real():
    registry = service.registry()
    prefixes = {"dialect", "survival", "spectral", "conjecture", "automata", "probe", "prior_art", "chaos", "hardware", "structuring", "governor", "voice", "spatial", "consolidation", "adaptive", "royalty", "portable", "credential", "shield", "compute"}
    assert prefixes <= {name.split(".")[0] for name in registry}
    for name, (module, request, scope) in registry.items():
        if name.split(".")[0] in prefixes:
            assert callable(module.perform) and request.model_json_schema()["additionalProperties"] is False
