"""Exact finite-game attribution and operator-funded, noncash credit accounting.

The value function is supplied, reviewed evidence. Shapley efficiency for that
function does not establish causal contribution to a real-world outcome.
"""
from __future__ import annotations

from datetime import datetime, timezone
from fractions import Fraction
import json
from math import factorial
import os
from typing import Annotated
from uuid import UUID, uuid4

from pydantic import StrictBool, Field, model_validator

from ..db import scoped
from .documents import Request
from .frontier_common import Quote, Sources, save_replay_record, sha


class PoolPolicy(Request):
    id: UUID
    tenant_id: UUID
    owner_id: UUID
    budget_credits: int = Field(strict=True, ge=1, le=1_000_000_000)
    max_award_credits: int = Field(strict=True, ge=1, le=1_000_000)
    expires_at: datetime
    purpose: str = Field(min_length=8, max_length=300)

    @model_validator(mode="after")
    def valid(self):
        if self.expires_at.tzinfo is None or self.max_award_credits > self.budget_credits:
            raise ValueError("A dated, finite royalty pool is required")
        return self


def policies(settings=None):
    raw = os.getenv("SKYLEE_ROYALTY_POOLS_JSON", "[]")
    if len(raw.encode()) > 65536:
        raise ValueError("Royalty registry exceeds 64 KiB")
    data = json.loads(raw)
    if not isinstance(data, list) or len(data) > 64:
        raise ValueError("Invalid royalty registry")
    result = [PoolPolicy.model_validate(row) for row in data]
    if len({p.id for p in result}) != len(result):
        raise ValueError("Royalty pool identifiers must be unique")
    return result


def enrolled(ctx, identifier):
    policy = next((p for p in getattr(ctx.settings, "royalty_policies", [])
                   if p.id == identifier and p.tenant_id == ctx.tenant and p.owner_id == ctx.owner), None)
    if policy is None or policy.expires_at <= datetime.now(timezone.utc):
        raise PermissionError("No current operator-funded royalty pool for this owner")
    ctx.require_valid_until(policy.expires_at)
    return policy


class Measurement(Request):
    coalition: list[Annotated[int, Field(strict=True)]] = Field(max_length=6)
    value: int = Field(strict=True, ge=-1_000_000_000, le=1_000_000_000)
    evidence: Quote

    @model_validator(mode="after")
    def unique(self):
        if any(type(i) is not int or i < 0 or i >= 6 for i in self.coalition) or len(set(self.coalition)) != len(self.coalition):
            raise ValueError("Coalition indices must be unique integers in 0..5")
        return self


class Value(Request):
    outcome_id: UUID
    contribution_ids: list[UUID] = Field(min_length=1, max_length=6)
    measurements: list[Measurement] = Field(min_length=2, max_length=64)
    metric: str = Field(min_length=3, max_length=300)
    evaluation_protocol: str = Field(min_length=20, max_length=2000)
    owner_reviewed: StrictBool


class Settle(Request):
    attribution_id: UUID
    attribution_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    pool_id: UUID
    credits: int = Field(strict=True, ge=1, le=1_000_000)
    owner_approved: StrictBool


class Balance(Request):
    pass


OPERATIONS = {"royalty.value": Value, "royalty.settle": Settle, "royalty.balance": Balance}
CONSENTS = {name: "shared_patterns" for name in OPERATIONS}


def finite_values(request: Value):
    n = len(request.contribution_ids)
    if len(set(request.contribution_ids)) != n or not request.owner_reviewed:
        raise ValueError("Distinct contributions and review of the evaluation protocol are required")
    values = {}
    for measurement in request.measurements:
        if any(i >= n for i in measurement.coalition):
            raise ValueError("Coalition index exceeds contributor count")
        mask = sum(1 << i for i in measurement.coalition)
        if mask in values:
            raise ValueError("Duplicate coalition")
        values[mask] = measurement.value
    if set(values) != set(range(1 << n)):
        raise ValueError("Exact attribution requires every coalition, including the empty baseline")
    shares = []
    for i in range(n):
        total = Fraction(0)
        for mask, value in values.items():
            if mask & (1 << i):
                continue
            size = mask.bit_count()
            total += Fraction(factorial(size) * factorial(n-size-1), factorial(n)) * (values[mask | (1 << i)]-value)
        shares.append(total)
    if sum(shares) != values[(1 << n)-1] - values[0]:
        raise ArithmeticError("Attribution efficiency failed")
    return shares, values


def allocate(shares, credits):
    """Hamilton allocation of a finite budget to positive shares; never round-mint."""
    if type(credits) is not int or credits <= 0:
        raise ValueError("Positive integer credits required")
    positive = [max(Fraction(0), value) for value in shares]
    total = sum(positive)
    if total <= 0:
        raise ValueError("No positive measured contribution to reward")
    exact = [credits * value / total for value in positive]
    result = [value.numerator // value.denominator for value in exact]
    order = sorted(range(len(shares)), key=lambda i: (-(exact[i]-result[i]), i))
    for i in order[:credits-sum(result)]:
        result[i] += 1
    if sum(result) != credits or any(v < 0 for v in result):
        raise ArithmeticError("Credit conservation failed")
    return result


async def load(ctx, sources, identifier, expected):
    value = (await sources.get(identifier, "royalty.attribution"))["payload"]
    request = Value.model_validate(value["request"])
    if sha(value) != expected:
        raise ValueError("Attribution digest changed")
    await sources.get(request.outcome_id, "intelligence.analysis")
    bindings = [await sources.quote(m.evidence) for m in request.measurements]
    shares, _ = finite_values(request)
    if bindings != value["source_bindings"] or [str(v) for v in shares] != value["shapley_values"]:
        raise ValueError("Attribution replay mismatch")
    contributors = []
    for index, identifier in enumerate(request.contribution_ids):
        shared = await ctx.shared_get(identifier, "shared_patterns")
        if sha(shared["fields"]) != value["contributions"][index]["fields_sha256"] or shared["contributor_id"] != value["contributions"][index]["contributor_id"]:
            raise ValueError("Reviewed contribution changed")
        contributors.append(shared)
    return value, request, shares, contributors


async def perform(ctx, operation, payload):
    request = OPERATIONS[operation].model_validate(payload)
    await ctx.require_consent("shared_patterns")
    if isinstance(request, Balance):
        async with scoped(ctx.pool, ctx.tenant) as db:
            total = await db.fetchrow("SELECT coalesce(sum(credits),0)::bigint AS earned, count(*) AS awards FROM horizon_credit_entries WHERE tenant_id=$1 AND beneficiary_id=$2", ctx.tenant, ctx.owner)
        return {"earned_credits": total["earned"], "award_count": total["awards"],
                "unit": "noncash_internal_credit", "redeemable_for_money": False, "automatic_gpu_entitlement": False}
    sources = Sources(ctx)
    if isinstance(request, Value):
        await sources.get(request.outcome_id, "intelligence.analysis")
        shares, values = finite_values(request)
        contributions = []
        for identifier in request.contribution_ids:
            shared = await ctx.shared_get(identifier, "shared_patterns")
            contributions.append({"id": str(identifier), "contributor_id": shared["contributor_id"], "fields_sha256": sha(shared["fields"])})
        bindings = [await sources.quote(m.evidence) for m in request.measurements]
        result = {"request": request.model_dump(mode="json"), "contributions": contributions,
                  "source_bindings": bindings, "shapley_values": [str(v) for v in shares],
                  "baseline": values[0], "total_gain": values[(1 << len(shares))-1]-values[0],
                  "method": "exact_coalition_shapley", "causal_attribution_proven": False,
                  "limits": "Exact for the reviewed finite value table; the system does not verify its measurement protocol or establish external causal contribution."}
        await sources.revalidate()
        rid = await save_replay_record(ctx, "royalty.attribution", result, [request.outcome_id, *{m.evidence.source_id for m in request.measurements}])
        return {"record_id": str(rid), "kind": "royalty.attribution", "payload_sha256": sha(result), **result}
    if not request.owner_approved:
        raise ValueError("The exact royalty award requires owner approval")
    policy = enrolled(ctx, request.pool_id)
    if request.credits > policy.max_award_credits:
        raise ValueError("Award exceeds the operator's per-outcome limit")
    value, original, shares, contributors = await load(ctx, sources, request.attribution_id, request.attribution_sha256)
    amounts = allocate(shares, request.credits)
    journal = uuid4()
    result = {"journal_id": str(journal), "pool_id": str(policy.id), "outcome_id": str(original.outcome_id),
              "credits": request.credits, "allocations": [{"contributor_id": c["contributor_id"], "credits": units}
                          for c, units in zip(contributors, amounts, strict=True)],
              "negative_share_policy": "retain negative valuations; reward positive shares only", "status": "settled",
              "unit": "noncash_internal_credit", "automatic_gpu_entitlement": False, "redeemable_for_money": False}
    await sources.revalidate()
    rid = await save_replay_record(ctx, "royalty.award", result, [request.attribution_id])
    ctx.pending_effects.append(("royalty_settle", policy, request, original.outcome_id, journal, rid,
                                [(UUID(c["id"]), c["contributor_id"], units) for c, units in zip(contributors, amounts, strict=True)]))
    return {"record_id": str(rid), "kind": "royalty.award", **result}


async def analysis_context(ctx, identifier):
    await ctx.require_consent("shared_patterns")
    sources = Sources(ctx)
    value = (await sources.get(identifier, "royalty.attribution"))["payload"]
    await load(ctx, sources, identifier, sha(value))
    await sources.revalidate()
    return {"result": {k: value[k] for k in ("method", "shapley_values", "baseline", "total_gain", "limits", "causal_attribution_proven")},
            "metric": value["request"]["metric"], "evaluation_protocol": value["request"]["evaluation_protocol"],
            "source_bindings": value["source_bindings"]}
