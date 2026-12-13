"""Independent V4 review regressions at the authorization/expiry boundaries.

The clocks and storage/DB interfaces below deliberately advance across awaited
boundaries. Production validation and transition code is exercised directly;
these tests do not claim PostgreSQL concurrency or cloud/runtime qualification.
"""
import base64
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest

from skylee.sovereign import common, frontier_state, multilingual, twin
from skylee.sovereign.frontier_common import sha


def context():
    return common.ServiceContext(
        tenant=uuid4(), owner=uuid4(), settings=SimpleNamespace(
            mode="local", master=base64.urlsafe_b64encode(b"r" * 32).decode()),
        models=None, router=None, vault=None, pool=None, storage=None,
    )


@pytest.mark.parametrize("extra", [
    " https://invented.example",
    " [Record:invented:abc]",
    " [Rule:invented]",
    " [00000000-0000-0000-0000-000000000000:2:3]",
])
def test_translation_rejects_fabricated_links_and_citations(extra):
    protected, values = multilingual.protect("A source statement without a link.")
    with pytest.raises(ValueError):
        multilingual.restore(protected + extra, values)


def test_translation_keeps_original_link_and_citation_exact():
    original = "Source https://example.org/report and [Record:original:abc], amount 12.50%."
    protected, values = multilingual.protect(original)
    assert multilingual.restore(protected, values) == original


@pytest.mark.asyncio
async def test_profile_expiring_during_fit_read_is_rejected(monkeypatch):
    expires = datetime(2030, 1, 1, 0, 0, 10, tzinfo=timezone.utc)

    class Clock(datetime):
        current = expires - timedelta(seconds=1)

        @classmethod
        def now(cls, tz=None):
            return cls.current if tz is None else cls.current.astimezone(tz)

    monkeypatch.setattr(twin, "datetime", Clock)
    monkeypatch.setattr(common, "datetime", Clock)
    fitted = {"fit": {"validation": {"gate_passed": True}}}
    profile = {"expires_at": expires.isoformat(), "fit_id": str(uuid4()), "fit_sha256": sha(fitted)}

    class Sources:
        fit_read = False

        async def get(self, identifier, kind):
            if kind == "twin.profile":
                return {"payload": profile}
            self.fit_read = True
            Clock.current = expires + timedelta(seconds=1)
            return {"payload": fitted}

    ctx = context()

    async def consent(scope):
        assert scope == "memory"
        return 1

    ctx.require_consent = consent
    sources = Sources()
    with pytest.raises(ValueError, match="[Ee]xpir|[Dd]eadline"):
        await twin.active_profile(ctx, uuid4(), sources)
    assert sources.fit_read


@pytest.mark.asyncio
async def test_publication_deadline_rechecked_after_source_lock_wait(monkeypatch):
    expires = datetime(2030, 1, 1, 0, 0, 10, tzinfo=timezone.utc)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return expires - timedelta(seconds=1)

    monkeypatch.setattr(common, "datetime", Clock)
    ctx = context()
    ctx.require_valid_until(Clock.fromisoformat(expires.isoformat()))
    ctx.read_sources.add(uuid4())

    class DB:
        current = expires - timedelta(seconds=1)

        async def fetchval(self, query, *args):
            assert "clock_timestamp" in query
            return self.current.timestamp() if "extract" in query.lower() else self.current

    db = DB()

    class Store:
        async def _source_live(self, connection, identifier, lock=False):
            assert connection is db and lock
            db.current = expires + timedelta(seconds=1)
            return True

    ctx.store = Store()
    with pytest.raises(ValueError, match="[Ee]xpir|[Dd]eadline"):
        await ctx.fence(db)


@pytest.mark.asyncio
@pytest.mark.parametrize("after_expiry", [True, False])
async def test_threshold_samples_clock_after_vault_row_lock(monkeypatch, after_expiry):
    now = 1_900_000_000
    ctx = context()
    ctx.consent_snapshot["memory"] = 1
    ctx.vault = SimpleNamespace(seal=lambda *args: b"test-encrypted-certificate")
    from skylee.sovereign.provenance import ReceiptSigner
    monkeypatch.delenv("RECEIPT_SIGNING_KEY", raising=False)
    signer = ReceiptSigner(ctx.settings)
    row = {"revision": 1, "state": "armed", "not_before": now - 10,
           "expires_at": now + 1, "heartbeat_seconds": 60, "consent_revision": 1,
           "release_authority_key": signer.public, "recovery_public_key": signer.public,
           "package_sha256": "a" * 64, "record_id": uuid4()}

    class DB:
        current = now

        async def fetchrow(self, query, *args):
            assert "FOR UPDATE" in query
            # A concurrent transaction held this row, then rolled back without
            # changing its revision after the vault's final expiry deadline.
            self.current = now + (2 if after_expiry else 0)
            return row

        async def fetchval(self, query, *args):
            if query.startswith("SELECT") and "clock_timestamp" in query:
                return self.current
            assert query.startswith("UPDATE threshold_vaults")
            return 2

    async def audit(*args, **kwargs):
        pass

    monkeypatch.setattr(frontier_state, "audit", audit)
    result = await frontier_state.commit(
        ctx, DB(), ("threshold_transition", uuid4(), 1, "release"), {})
    if after_expiry:
        assert result["state"] == "expired"
        assert "release_certificate" not in result
    else:
        assert result["state"] == "released"
        # The task-result encryption happens after this transition. Its final
        # publication must remain bound to the vault's policy deadline too.
        assert min(ctx.publication_deadlines).timestamp() == row["expires_at"]
