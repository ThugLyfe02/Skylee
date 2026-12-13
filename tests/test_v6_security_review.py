"""Focused regression tests from independent V6 control-plane review.

The post-lock deadline test uses deliberately delayed database-return semantics,
not a real SQL concurrency claim; full SQL transactions are qualified elsewhere.
"""
from copy import deepcopy
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from pydantic import ValidationError
import pytest

from skylee.crypto import Vault, b64, context as encryption_context
from skylee.sovereign import compute_economics as compute, portable, royalties, royalty_state, service
from skylee.sovereign.documents import canonical
from skylee.sovereign.frontier_common import sha
from skylee.sovereign.provenance import ReceiptSigner
from test_v6_control import certificate_fixture, ctx, offer, public, raw_private
from test_v5_decision import quote


@pytest.mark.parametrize("value", [True, False, 1.0, "1"])
def test_credit_coalition_indexes_reject_bool_float_and_text_before_value_table(value):
    with pytest.raises(ValidationError):
        royalties.Measurement(coalition=[value], value=1, evidence=quote(ctx()))


@pytest.mark.parametrize("interval", [5e-324, 1e-300, .009])
def test_compute_checkpoint_interval_rejects_subresolution_values_before_overflow(interval):
    raw = offer(ctx()).model_dump(mode="json")
    raw["min_checkpoint_interval_seconds"] = interval
    with pytest.raises(ValidationError):
        compute.Offer.model_validate(raw)


@pytest.mark.asyncio
async def test_royalty_contributor_expired_while_row_lock_waited_cannot_reach_pool_debit():
    context = ctx()
    policy = royalties.PoolPolicy(id=uuid4(), tenant_id=context.tenant, owner_id=context.owner,
        budget_credits=100, max_award_credits=10, expires_at=datetime.now(timezone.utc)+timedelta(hours=1),
        purpose="Controlled noncash regression pool")
    context.settings.royalty_policies = [policy]
    contributor, beneficiary = uuid4(), uuid4()
    context.contributor_id = lambda owner: "pseudonym" if owner == beneficiary else "wrong"
    request = royalties.Settle(attribution_id=uuid4(), attribution_sha256="0"*64,
                               pool_id=policy.id, credits=7, owner_approved=True)

    class DelayedLockDatabase:
        def __init__(self): self.pool_debits = 0
        async def execute(self, sql, *_):
            assert "INSERT INTO horizon_credit_pools" in sql
        async def fetchrow(self, sql, *_):
            if "FROM horizon_credit_pools" in sql:
                return {"policy_sha256": sha(policy.model_dump(mode="json"))}
            if "FROM horizon_credit_settlements" in sql:
                return None
            if "FROM sovereign_contributions" in sql:
                assert "FOR SHARE" in sql
                # The SQL predicate was satisfied before waiting. Time moved
                # beyond expiry before this locked row reached application code.
                return {"owner_id": beneficiary, "expires_at": datetime.now(timezone.utc)-timedelta(milliseconds=1)}
            raise AssertionError("Unexpected statement")
        async def fetchval(self, *_):
            self.pool_debits += 1
            raise AssertionError("Expired contribution reached credit debit")

    database = DelayedLockDatabase()
    effect = ("royalty_settle", policy, request, uuid4(), uuid4(), uuid4(), [(contributor, "pseudonym", 7)])
    with pytest.raises(ValueError, match="expired"):
        await royalty_state.commit(context, database, effect, {})
    assert database.pool_debits == 0


@pytest.mark.asyncio
async def test_signed_offline_delta_cannot_move_between_packages_or_device_keys():
    context = ctx()
    source = quote(context, "Owner-controlled base content\n")
    receiver, device = X25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    request = {"title": "Controlled private snapshot", "sources": [source.model_dump(mode="json")],
               "recipient_public_key": public(receiver), "device_signing_public_key": public(device), "owner_approved_export": True}
    first = await portable.perform(context, "portable.seal", request)
    second = await portable.perform(context, "portable.seal", request)
    snapshot = portable.decrypt_snapshot(first["package"], raw_private(receiver), ReceiptSigner(context.settings).public)
    item = snapshot["items"][0]
    delta = {"version": portable.VERSION, "snapshot_id": snapshot["snapshot_id"], "package_sha256": first["package_sha256"],
             "changes": [{"item_id": item["id"], "base_sha256": item["base_sha256"], "text": "Reviewed local revision\n"}]}
    payload = {"package_id": second["record_id"], "delta": delta, "signature": b64(device.sign(canonical(delta))),
               "current_sources": [{"item_id": item["id"], "evidence": source.model_dump(mode="json")}], "owner_reviewed_current_bindings": True}
    with pytest.raises(ValueError, match="another package"):
        await portable.perform(context, "portable.merge", payload)
    wrong_key = deepcopy(payload)
    wrong_key["package_id"] = first["record_id"]
    wrong_key["signature"] = b64(Ed25519PrivateKey.generate().sign(canonical(delta)))
    before = len(context.store.writes)
    with pytest.raises(ValueError, match="Invalid offline delta signature"):
        await portable.perform(context, "portable.merge", wrong_key)
    assert len(context.store.writes) == before and not context.pending_effects


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["credential.verify", "portable.merge"])
async def test_rejected_user_signature_fails_task_permanently_without_worker_retry(monkeypatch, operation):
    """Real signatures, encryption, dispatcher and worker; database I/O is recorded."""
    from skylee import worker as worker_module

    if operation == "credential.verify":
        context, _, issued = await certificate_fixture()
        certificate = deepcopy(issued["certificate"])
        certificate["claims"]["passed"] += 1
        payload = {"certificate": certificate, "trusted_public_key": ReceiptSigner(context.settings).public,
                   "expected_audience": "synthetic-reviewer"}
    else:
        context = ctx()
        source = quote(context, "Owner-reviewed base content\n")
        receiver, device = X25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        exported = await portable.perform(context, "portable.seal", {
            "title": "Controlled worker signature regression", "sources": [source.model_dump(mode="json")],
            "recipient_public_key": public(receiver), "device_signing_public_key": public(device),
            "owner_approved_export": True})
        snapshot = portable.decrypt_snapshot(exported["package"], raw_private(receiver), ReceiptSigner(context.settings).public)
        item = snapshot["items"][0]
        delta = {"version": portable.VERSION, "package_sha256": exported["package_sha256"],
                 "snapshot_id": snapshot["snapshot_id"], "changes": [{"item_id": item["id"],
                     "base_sha256": item["base_sha256"], "text": "Owner's offline note\n"}]}
        payload = {"package_id": exported["record_id"], "delta": delta,
                   "signature": b64(Ed25519PrivateKey.generate().sign(canonical(delta))),
                   "current_sources": [{"item_id": item["id"], "evidence": source.model_dump(mode="json")}],
                   "owner_reviewed_current_bindings": True}

    job = {"id": uuid4(), "tenant_id": context.tenant, "owner_id": context.owner,
           "resource_id": uuid4(), "lease_token": uuid4(), "attempts": 1, "max_attempts": 3, "kind": "sovereign"}
    vault = Vault(context.settings)
    task = {"state": "queued", "operation": operation, "consent_snapshot": {}, "payload_cipher":
        vault.seal(payload, encryption_context(context.tenant, context.owner, job["resource_id"], "task-input"))}

    class RecordingDatabase:
        task_state = "queued"
        error_code = None
        job_done = False

        async def fetchrow(self, query, *_):
            if query.startswith("SELECT * FROM sovereign_tasks"):
                return task
            if query.strip().startswith("SELECT attempts,max_attempts FROM jobs"):
                assert "lease_until>clock_timestamp()" in query and "FOR UPDATE" in query
                return {"attempts":job["attempts"],"max_attempts":job["max_attempts"]}
            raise AssertionError("Unexpected database read or worker retry: "+query)

        async def fetchval(self, query, *args):
            if query.startswith("SELECT id FROM jobs"):
                return job["id"]
            assert query.strip().startswith("UPDATE sovereign_tasks SET state=$5")
            assert args[:4] == (context.tenant,context.owner,job["resource_id"],job["lease_token"])
            assert "state='running'" in query and "generation=$4" in query
            self.task_state,self.error_code=args[4:6]
            return job["resource_id"]

        async def execute(self, query, *args):
            assert "SET state='active'" not in query
            if query.startswith("UPDATE jobs SET status='done'"):
                self.job_done = True
            return "UPDATE 1"

    database = RecordingDatabase()
    audit_events = []

    @asynccontextmanager
    async def scoped_io(_pool, tenant):
        assert tenant == context.tenant
        yield database

    async def fence_io(_database):
        assert _database is database

    async def audit_io(_database, _tenant, _owner, event, _resource, metadata):
        audit_events.append((event, metadata))

    context.fence = fence_io
    context.router = SimpleNamespace(calls=0, tokens=0)
    monkeypatch.setattr(service, "scoped", scoped_io)
    monkeypatch.setattr(worker_module, "scoped", scoped_io)
    monkeypatch.setattr(service, "from_state", lambda *args, **kwargs: context)
    monkeypatch.setattr(service, "audit", audit_io)
    from skylee import db as db_module
    monkeypatch.setattr(db_module, "audit", audit_io)
    worker = worker_module.Worker.__new__(worker_module.Worker)
    worker.s, worker.pool, worker.models = context.settings, object(), None
    worker.vault, worker.router, worker.storage = vault, context.router, None
    before = len(context.store.writes)
    await worker.process(job)

    assert database.task_state == "failed" and database.error_code == "ValueError"
    assert database.job_done, "Permanent rejection must complete the queue item without a retry"
    assert len(context.store.writes) == before and not context.pending_effects
    assert audit_events == [
        ("sovereign.task.started", {"operation":operation,"attempt":1}),
        ("sovereign.task.failed", {"operation":operation,"code":"ValueError","retryable":False,"attempt":1}),
    ]
