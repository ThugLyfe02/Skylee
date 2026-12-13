"""Regression and fault-injection tests for the V8 execution slice."""
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from skylee.sovereign import runtime_assurance as r


def row(state="running", job="running", expired=False, matches=True, attempts=1):
    return dict(state=state, job_status=job, expired=expired, generation_matches=matches,
                attempts=attempts, max_attempts=3)


@pytest.mark.parametrize("value,expected", [
    (row(), "active_lease"),
    (row(expired=True), "expired_lease_recoverable"),
    (row(expired=True, attempts=3), "exhausted_lease"),
    (row(matches=False), "claim_pending_initialization"),
    (row("queued", "queued"), "awaiting_worker"),
    (row("running", "queued"), "awaiting_reclaim"),
    (row("queued", None), "missing_job"),
    (row("running", "dead"), "dead_job_pending_reconciliation"),
    (row("running", "done"), "premature_job_acknowledgement"),
    (row("complete", "running"), "terminal"),
    (row("cancelled", "queued"), "terminal"),
    (row("failed", "dead"), "terminal"),
])
def test_classification(value, expected):
    assert r.classify(value) == expected


def test_truncated_snapshot_does_not_claim_global_health():
    report = r.summarize([row()] * 199 + [row(job="dead"), row(job=None)])
    assert report["sample_size"] == 200 and report["sample_truncated"]
    assert report["operator_attention_count"] == 1
    assert report["scope"] == "latest_owner_tasks_only"
    assert report["production_authority"] is False


@pytest.mark.asyncio
async def test_snapshot_is_owner_scoped_and_metadata_only():
    db = AsyncMock()
    db.fetch.return_value = [row()]
    p = SimpleNamespace(tenant=uuid4(), user=uuid4())
    result = await r.snapshot(db, p)
    query, tenant, owner, limit = db.fetch.await_args.args
    assert (tenant, owner, limit) == (p.tenant, p.user, 201)
    assert "j.owner_id=t.owner_id" in query and "t.owner_id=$2" in query
    assert "payload_cipher" not in query and "result_cipher" not in query
    assert result["lifecycle"] == {"active_lease": 1}


@pytest.mark.asyncio
@pytest.mark.parametrize("lease,changed,permanent,expected", [
    (None, None, False, "lease_lost"),
    ({"attempts": 1, "max_attempts": 3}, None, False, "superseded"),
    ({"attempts": 1, "max_attempts": 3}, True, False, "retry"),
    ({"attempts": 3, "max_attempts": 3}, True, False, "exhausted"),
    ({"attempts": 1, "max_attempts": 3}, True, True, "failed"),
])
async def test_failure_fence(monkeypatch, lease, changed, permanent, expected):
    from skylee import db as db_module
    audit = AsyncMock()
    monkeypatch.setattr(db_module, "audit", audit)
    db = AsyncMock()
    db.fetchrow.return_value = lease
    db.fetchval.return_value = changed
    p = SimpleNamespace(tenant=uuid4(), user=uuid4())
    job = dict(id=uuid4(), resource_id=uuid4(), lease_token=uuid4())
    result = await r.record_failure(db,p,job,"axiom.world",RuntimeError("private"),permanent)
    assert result == expected
    query, *args = db.fetchrow.await_args.args
    assert args == [job["id"],p.tenant,p.user,job["resource_id"],job["lease_token"]]
    assert "lease_until>clock_timestamp()" in query and "FOR UPDATE" in query
    if expected in ("lease_lost","superseded"):
        db.execute.assert_not_awaited()
        audit.assert_not_awaited()
        if expected == "lease_lost":
            db.fetchval.assert_not_awaited()
    else:
        query, *args = db.fetchval.await_args.args
        assert args[:4] == [p.tenant,p.user,job["resource_id"],job["lease_token"]]
        assert "state='running'" in query and "generation=$4" in query
        assert args[4] == ("queued" if expected=="retry" else "failed")
        audit.assert_awaited_once()
        assert "private" not in str(audit.await_args)
