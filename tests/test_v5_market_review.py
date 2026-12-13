"""Independent LMSR math and state-transport contract review.

Decimal arithmetic and production AES-GCM are real. Database rows, locking
responses and database clock results are explicit I/O fixtures; these tests do
not replace the actual PostgreSQL migration/transaction tests.
"""
from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from decimal import Decimal, localcontext
import math
import os
import random
from types import SimpleNamespace
from uuid import uuid4

from cryptography.exceptions import InvalidTag
import pytest

from skylee.crypto import Vault, b64, context as aad_context
from skylee.sovereign import markets as m, market_state as ms
from skylee.sovereign.common import ConsentRequired
from skylee.sovereign.frontier_common import Quote, sha
from skylee.sovereign.store import RecordUnavailable


def quote():
    text = "An explicit synthetic event and its declared market resolution rule."
    return Quote(source_id=uuid4(), pointer="/text", start=0, text=text, payload_sha256=sha({"text": text}))


def opened(*, outcomes=None, liquidity=1000000, budget=1000000000, closes_at=None):
    return m.Open(claim="A declared synthetic finite claim", outcomes=outcomes or ["yes", "no"],
        resolution_rule="Resolve this synthetic claim using the supplied exact owner-reviewed observation.",
        closes_at=closes_at or datetime.now(timezone.utc)+timedelta(hours=1), liquidity_micros=liquidity,
        forecasters=[{"id": "alice", "description": "First synthetic forecaster", "budget_micros": budget},
                     {"id": "bob", "description": "Second synthetic forecaster", "budget_micros": budget}],
        source_quotes=[quote()], owner_approved=True)


def trade(state, *, owner="alice", outcome="yes", shares=100000, cap=1000000000000, forecast=None, market_id=None):
    count = len(state["q_micros"])
    return m.Trade(market_id=market_id or uuid4(), expected_revision=state["revision"], forecaster=owner,
        outcome=outcome, shares_micros=shares, maximum_cost_micros=cap,
        forecast=forecast or [1/count]*count, evidence=quote(), owner_approved=True)


def decimal_cost(q, liquidity):
    with localcontext() as ctx:
        ctx.prec = 80
        b = Decimal(liquidity)
        maximum = Decimal(max(q))
        return maximum+b*sum(((Decimal(value)-maximum)/b).exp() for value in q).ln()


def invariant(state):
    definition = m.Open.model_validate(state["definition"])
    accounts = state["accounts"]
    assert state["q_micros"] == [sum(account["positions_micros"][index] for account in accounts.values()) for index in range(len(definition.outcomes))]
    assert state["collected_micros"] == sum(account["spent_micros"] for account in accounts.values())
    assert state["trades"] == sum(account["trade_count"] for account in accounts.values())
    for forecaster in definition.forecasters:
        account = accounts[forecaster.id]
        payout = 0 if state["status"] == "open" else account["positions_micros"][definition.outcomes.index(state["resolution"]["outcome"])]
        assert account["balance_micros"] == forecaster.budget_micros-account["spent_micros"]+payout
        assert account["balance_micros"] >= 0


def test_lmsr_cost_matches_independent_high_precision_logsumexp_and_rounds_up():
    rng = random.Random(82)
    for _ in range(100):
        count, liquidity = rng.randint(2, 8), rng.choice([10**6, 10**8, 10**10])
        q = [rng.randint(0, 20)*liquidity+rng.randint(0, 1000) for _ in range(count)]
        outcome, shares = rng.randrange(count), rng.randint(1, 4*liquidity)
        after = list(q); after[outcome] += shares
        with localcontext() as ctx:
            ctx.prec = 80
            expected = decimal_cost(after, liquidity)-decimal_cost(q, liquidity)
        billed, continuous = m.cost(q, liquidity, outcome, shares)
        assert abs(Decimal.from_float(continuous)-expected) < Decimal(".001")
        assert Decimal(billed) >= expected and Decimal(billed)-expected < Decimal("2.001")
        assert type(billed) is int and billed >= 1


def test_lmsr_extreme_odds_underflow_never_creates_free_shares():
    liquidity = 1000000
    q = [2000*liquidity, 0]
    assert m.prices(q, liquidity) == [1.0, 0.0]
    billed, continuous = m.cost(q, liquidity, 1, 1)
    assert billed == 1 and continuous == 0
    assert m.cost(q, liquidity, 0, 1)[0] >= 1
    assert math.fsum(m.prices(q, liquidity)) == 1


def test_lmsr_prices_shift_invariant_and_purchase_increases_chosen_price():
    q, liquidity = [3000000, 1000000, 2000000], 1000000
    before = m.prices(q, liquidity)
    assert m.prices([value+999999999999 for value in q], liquidity) == before
    after = list(q); after[1] += 100000
    updated = m.prices(after, liquidity)
    assert updated[1] > before[1] and updated[0] < before[0] and updated[2] < before[2]
    assert math.fsum(updated) == pytest.approx(1)


def test_real_500_trade_ledger_conserves_accounts_and_respects_lmsr_loss_bound():
    definition = opened()
    state, rng = m.initial(definition), random.Random(513)
    for step in range(500):
        request = trade(state, owner="alice" if step % 2 else "bob", outcome=rng.choice(definition.outcomes), shares=rng.randint(1, 100000))
        previous = deepcopy(state)
        state, receipt = m.apply_trade(state, request)
        assert previous["revision"]+1 == state["revision"] == receipt["revision"]
        invariant(state)
        liability = max(state["q_micros"])-state["collected_micros"]
        assert liability <= definition.liquidity_micros*math.log(len(definition.outcomes))+1e-8
    with localcontext() as ctx:
        ctx.prec = 80
        continuous_total = decimal_cost(state["q_micros"], definition.liquidity_micros)-decimal_cost([0, 0], definition.liquidity_micros)
    assert Decimal(state["collected_micros"]) >= continuous_total
    assert Decimal(state["collected_micros"])-continuous_total < 1001
    assert state["revision"] == 501
    with pytest.raises(ValueError, match="trade bound"):
        m.apply_trade(state, trade(state, shares=1))


@pytest.mark.parametrize("failure", ["budget", "slippage", "stale_revision", "outcome", "forecaster", "forecast_dimension", "oversized_shares"])
def test_market_rejects_overspend_or_invalid_transition_without_mutating_state(failure):
    state = m.initial(opened(budget=1000000))
    request = trade(state)
    if failure == "budget": request = trade(state, shares=4000000)
    elif failure == "slippage": request = trade(state, cap=1)
    elif failure == "stale_revision": request = request.model_copy(update={"expected_revision": 2})
    elif failure == "outcome": request = request.model_copy(update={"outcome": "unknown"})
    elif failure == "forecaster": request = request.model_copy(update={"forecaster": "unknown"})
    elif failure == "forecast_dimension": request = request.model_copy(update={"forecast": [.25, .25, .5]})
    else: request = request.model_copy(update={"shares_micros": 4000001})
    before = deepcopy(state)
    with pytest.raises(ValueError):
        m.apply_trade(state, request)
    assert state == before


def test_market_resolution_payout_brier_and_terminal_transition_rules():
    state = m.initial(opened())
    state, _ = m.apply_trade(state, trade(state, shares=1000000, forecast=[.9, .1]))
    resolution = m.Resolve(market_id=uuid4(), expected_revision=state["revision"], realized_outcome="yes",
        outcome_evidence=quote(), owner_verified_resolution=True)
    resolved, evidence = m.resolve(state, resolution, {"citation": "test-observation"})
    invariant(resolved)
    assert resolved["revision"] == 3 and resolved["status"] == "resolved"
    by_name = {row["forecaster"]: row for row in evidence["payouts"]}
    assert by_name["alice"]["payout_micros"] == 1000000
    assert by_name["alice"]["last_forecast_brier"] == pytest.approx(.02)
    assert by_name["bob"]["last_forecast_brier"] is None
    assert not evidence["factual_truth_established_by_software"]
    assert not m.report(resolved)["prices_are_calibrated_probabilities"]
    with pytest.raises(ValueError): m.apply_trade(resolved, trade(resolved))
    with pytest.raises(ValueError): m.resolve(resolved, resolution.model_copy(update={"expected_revision": 3}), {})


class CountingVault(Vault):
    def __init__(self):
        super().__init__(SimpleNamespace(mode="local", master=b64(os.urandom(32))))
        self.opens = 0
    def open(self, blob, aad):
        self.opens += 1
        return super().open(blob, aad)


def state_context():
    ctx = SimpleNamespace(tenant=uuid4(), owner=uuid4(), consent_snapshot={"memory": 7}, pending_effects=[],
        vault=CountingVault(), pool=object(), checked_sources=[], source_live=True)
    async def consent(scope):
        assert scope == "memory"
        return ctx.consent_snapshot[scope]
    async def describe(identifier):
        if not ctx.source_live: raise RecordUnavailable("Test source withdrawn")
        ctx.checked_sources.append(identifier)
        return {"id": str(identifier)}
    ctx.require_consent, ctx.store = consent, SimpleNamespace(describe=describe)
    return ctx


def state_row(ctx, state, identifier=None):
    identifier = identifier or uuid4()
    record = uuid4()
    return {"id": identifier, "tenant_id": ctx.tenant, "owner_id": ctx.owner,
        "record_id": record, "latest_record_id": record, "consent_revision": 7,
        "revision": state["revision"], "status": state["status"],
        "closes_at": datetime.fromisoformat(state["definition"]["closes_at"]),
        "state_sha256": sha(state), "definition_sha256": sha(state["definition"]),
        "state_cipher": ctx.vault.seal(state, aad_context(ctx.tenant, ctx.owner, identifier, "market-state"))}


class LedgerTransport:
    """Test-only responses at SQL I/O boundaries, not a SQL engine."""
    def __init__(self, row, *, clock=None, reject_write=False):
        self.row, self.clock = deepcopy(row), clock or datetime.now(timezone.utc)
        self.reject_write, self.calls, self.events = reject_write, [], []
    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        assert args[:3] == (self.row["tenant_id"], self.row["owner_id"], self.row["id"])
        return deepcopy(self.row)
    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        if query == "SELECT clock_timestamp()": return self.clock
        if query.lstrip().startswith("UPDATE discovery_markets"):
            if self.reject_write: return None
            assert args[:3] == (self.row["tenant_id"], self.row["owner_id"], self.row["id"])
            assert args[8] == self.row["revision"]
            self.row.update(revision=args[3], status=args[4], state_cipher=args[5], state_sha256=args[6], latest_record_id=args[7])
            return args[3]
        if query.lstrip().startswith("INSERT INTO discovery_markets"):
            return None if self.reject_write else args[2]
        raise AssertionError("Unexpected state transport operation")
    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "INSERT INTO discovery_market_events" in query: self.events.append(args)
        return "INSERT 0 1"


def bind_database(monkeypatch, db):
    @asynccontextmanager
    async def scoped(pool, tenant):
        yield db
    async def audit(*args, **kwargs):
        return None
    monkeypatch.setattr(ms, "scoped", scoped)
    monkeypatch.setattr(ms, "audit", audit)


async def staged_trade(ctx):
    old = m.initial(opened())
    row = state_row(ctx, old)
    request = trade(old, market_id=row["id"])
    new, _ = m.apply_trade(old, request)
    await ms.stage_update(ctx, row, old, new, uuid4(), request)
    return row, old, new, ctx.pending_effects[-1]


@pytest.mark.asyncio
async def test_market_state_uses_actual_authenticated_envelope_binding(monkeypatch):
    ctx, state = state_context(), m.initial(opened())
    row = state_row(ctx, state)
    db = LedgerTransport(row); bind_database(monkeypatch, db)
    _, recovered = await ms.read(ctx, row["id"])
    assert recovered == state and ctx.vault.opens == 1
    assert ctx.checked_sources == [row["record_id"]]
    for wrong in ((uuid4(), ctx.owner, row["id"]), (ctx.tenant, uuid4(), row["id"]), (ctx.tenant, ctx.owner, uuid4())):
        with pytest.raises(InvalidTag):
            ctx.vault.open(row["state_cipher"], aad_context(*wrong, "market-state"))


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["retired", "erased", "consent", "source", "oversized"])
async def test_market_state_refuses_unavailable_data_before_decryption(monkeypatch, failure):
    ctx, state = state_context(), m.initial(opened())
    row = state_row(ctx, state)
    if failure == "retired": row["status"] = "retired"
    elif failure == "erased": row["state_cipher"] = None
    elif failure == "consent": row["consent_revision"] = 6
    elif failure == "source": ctx.source_live = False
    else: row["state_cipher"] = b"x"*262145
    bind_database(monkeypatch, LedgerTransport(row))
    with pytest.raises((RecordUnavailable, ConsentRequired, ValueError)):
        await ms.read(ctx, row["id"])
    assert ctx.vault.opens == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("field,value", [("state_sha256", "0"*64), ("revision", 2), ("status", "resolved")])
async def test_market_encrypted_state_and_row_identity_must_agree(monkeypatch, field, value):
    ctx, state = state_context(), m.initial(opened())
    row = state_row(ctx, state); row[field] = value
    bind_database(monkeypatch, LedgerTransport(row))
    with pytest.raises(ValueError, match="integrity"):
        await ms.read(ctx, row["id"])


@pytest.mark.asyncio
async def test_market_commit_replays_transition_and_records_exact_encrypted_state(monkeypatch):
    ctx = state_context()
    row, old, new, effect = await staged_trade(ctx)
    db = LedgerTransport(row); bind_database(monkeypatch, db)
    result = {"opaque_task": "result"}
    assert await ms.commit(ctx, db, effect, result) is result
    assert db.calls[0][0] == "fetchrow" and "FOR UPDATE" in db.calls[0][1]
    assert db.row["revision"] == new["revision"] and db.row["state_sha256"] == sha(new)
    assert ctx.vault.open(db.row["state_cipher"], aad_context(ctx.tenant, ctx.owner, row["id"], "market-state")) == new
    assert len(db.events) == 1
    assert db.events[0][:4] == (ctx.tenant, ctx.owner, row["id"], new["revision"])
    assert db.events[0][-1] == "traded"


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["revision", "hash", "root", "latest", "terminal", "consent"])
async def test_market_commit_rejects_concurrent_or_rebound_state_without_receipt(monkeypatch, failure):
    ctx = state_context()
    row, old, new, effect = await staged_trade(ctx)
    if failure == "revision": row["revision"] += 1
    elif failure == "hash": row["state_sha256"] = "0"*64
    elif failure == "root": row["record_id"] = uuid4()
    elif failure == "latest": row["latest_record_id"] = uuid4()
    elif failure == "terminal": row["status"] = "resolved"
    else: row["consent_revision"] += 1
    db = LedgerTransport(row); bind_database(monkeypatch, db)
    with pytest.raises((ValueError, ConsentRequired)):
        await ms.commit(ctx, db, effect, {})
    assert not db.events and not any("UPDATE discovery_markets" in query for _, query, _ in db.calls)


@pytest.mark.asyncio
async def test_market_commit_does_not_trust_sandbox_or_staged_balance_mutation(monkeypatch):
    ctx = state_context()
    row, old, new, effect = await staged_trade(ctx)
    new["accounts"]["alice"]["balance_micros"] += 1
    db = LedgerTransport(row); bind_database(monkeypatch, db)
    with pytest.raises(ValueError, match="replay"):
        await ms.commit(ctx, db, effect, {})
    assert not db.events


@pytest.mark.asyncio
async def test_market_close_is_rechecked_after_waiting_for_row_lock(monkeypatch):
    ctx = state_context()
    row, old, new, effect = await staged_trade(ctx)
    db = LedgerTransport(row, clock=row["closes_at"]); bind_database(monkeypatch, db)
    with pytest.raises(ValueError, match="waiting for the state lock"):
        await ms.commit(ctx, db, effect, {})
    assert not db.events
    assert db.calls[0][0] == "fetchrow" and db.calls[1][1] == "SELECT clock_timestamp()"


@pytest.mark.asyncio
async def test_market_final_update_rejection_never_emits_success_receipt(monkeypatch):
    ctx = state_context()
    row, old, new, effect = await staged_trade(ctx)
    db = LedgerTransport(row, reject_write=True); bind_database(monkeypatch, db)
    with pytest.raises(ValueError, match="revision/time fence"):
        await ms.commit(ctx, db, effect, {})
    assert not db.events
    assert db.row["state_sha256"] == sha(old)
    updates = [(query, args) for _, query, args in db.calls if query.lstrip().startswith("UPDATE discovery_markets")]
    assert len(updates) == 1
    # The contract must send the second database-time predicate to SQL; this is
    # checked structurally here and executed by the separate PostgreSQL suite.
    assert "clock_timestamp()<closes_at" in updates[0][0]
    assert updates[0][1][-1] == old["revision"]


@pytest.mark.asyncio
async def test_market_resolution_requires_database_close_and_cannot_reuse_old_revision(monkeypatch):
    ctx = state_context()
    state = m.initial(opened())
    state, _ = m.apply_trade(state, trade(state))
    row = state_row(ctx, state)
    request = m.Resolve(market_id=row["id"], expected_revision=state["revision"], realized_outcome="yes",
        outcome_evidence=quote(), owner_verified_resolution=True)
    updated, _ = m.resolve(state, request, {"citation": "test-only-resolution"})
    await ms.stage_update(ctx, row, state, updated, uuid4(), request)
    effect = ctx.pending_effects[-1]
    premature = LedgerTransport(row, clock=row["closes_at"]-timedelta(microseconds=1)); bind_database(monkeypatch, premature)
    with pytest.raises(ValueError, match="resolution window"):
        await ms.commit(ctx, premature, effect, {})
    assert not premature.events
    closed = LedgerTransport(row, clock=row["closes_at"]); bind_database(monkeypatch, closed)
    await ms.commit(ctx, closed, effect, {})
    assert closed.row["status"] == "resolved" and closed.events[0][-1] == "resolved"
    with pytest.raises(ValueError, match="Concurrent"):
        await ms.commit(ctx, closed, effect, {})
    assert len(closed.events) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["revision", "hash", "retirement"])
async def test_market_snapshot_cannot_publish_after_state_change(monkeypatch, change):
    ctx = state_context()
    state = m.initial(opened())
    row = state_row(ctx, state)
    effect = ("market_snapshot", row["id"], row["revision"], row["state_sha256"])
    if change == "revision": row["revision"] += 1
    elif change == "hash": row["state_sha256"] = "0"*64
    else: row.update(status="retired", revision=row["revision"]+1, state_cipher=None)
    db = LedgerTransport(row); bind_database(monkeypatch, db)
    with pytest.raises(ValueError, match="changed"):
        await ms.commit(ctx, db, effect, {})
    assert not db.events


@pytest.mark.asyncio
async def test_market_open_has_database_clock_admission_and_no_receipt_on_rejection(monkeypatch):
    ctx = state_context()
    state = m.initial(opened())
    row = state_row(ctx, state)
    await ms.stage_open(ctx, row["id"], row["record_id"], state)
    effect = ctx.pending_effects[-1]
    db = LedgerTransport(row, reject_write=True); bind_database(monkeypatch, db)
    with pytest.raises(ValueError, match="expired"):
        await ms.commit(ctx, db, effect, {})
    assert not db.events
    statement = db.calls[0][1]
    assert "clock_timestamp()" in statement


def test_market_schema_grants_receipts_no_mutation_and_keeps_immutable_policy():
    # This is a static deployment contract check, not a substitute for executing
    # RLS, triggers and role permissions against PostgreSQL.
    from pathlib import Path
    sql = (Path(__file__).resolve().parents[1]/"db"/"discovery_schema.sql").read_text()
    assert "GRANT INSERT ON discovery_markets,discovery_market_events TO skylee_worker" in sql
    assert "GRANT UPDATE(revision,status,state_cipher,state_sha256,latest_record_id,updated_at) ON discovery_markets" in sql
    assert "GRANT UPDATE ON discovery_market_events" not in sql and "GRANT DELETE ON discovery_market_events" not in sql
    assert "market policy binding is immutable" in sql
    assert "OLD.status='retired'" in sql and "market is terminal" in sql
    assert "CHECK((status='retired')=(state_cipher IS NULL))" in sql
