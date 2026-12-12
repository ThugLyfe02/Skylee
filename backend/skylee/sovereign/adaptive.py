"""Voluntary presentation preferences with finite Beta-Bernoulli uncertainty.

Observations are explicit user choices, not dwell-time, cursor or psychometric
inferences. No output is automatically deployed as a policy or personality.
"""
from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Literal
from uuid import UUID

from pydantic import Field, StrictBool, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, save_replay_record, sha

VERSION = "explicit-preference-posterior-v1"
Dimension = Literal["detail", "challenge", "visuals", "pace"]
DIMENSIONS = ("detail", "challenge", "visuals", "pace")


class Choice(Request):
    event_id: UUID
    dimension: Dimension
    preferred_high: StrictBool
    observed_at: datetime
    evidence: Quote

    @model_validator(mode="after")
    def dated(self):
        if self.observed_at.tzinfo is None:
            raise ValueError("Preference observations require timezone-aware dates")
        return self


class Fit(Request):
    observations: list[Choice] = Field(min_length=1, max_length=256)
    prior_alpha: int = Field(default=1, ge=1, le=20)
    prior_beta: int = Field(default=1, ge=1, le=20)
    credible_mass: float = Field(default=.95, ge=.8, le=.99)
    owner_confirmed_choices: StrictBool
    assumptions: str = Field(min_length=20, max_length=2000)

    @model_validator(mode="after")
    def explicit_choices(self):
        if not self.owner_confirmed_choices:
            raise ValueError("Explicit owner confirmation of every preference choice is required")
        if len({o.event_id for o in self.observations}) != len(self.observations):
            raise ValueError("Each preference event must be unique")
        spans = [(o.dimension, o.evidence.source_id, o.evidence.pointer, o.evidence.start, o.evidence.text) for o in self.observations]
        if len(set(spans)) != len(spans):
            raise ValueError("The same preference evidence cannot be counted twice")
        return self


class Review(Request):
    fit_id: UUID
    fit_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    selected: dict[Dimension, float] = Field(min_length=4, max_length=4)
    owner_approved: StrictBool
    expires_at: datetime
    note: str = Field(min_length=10, max_length=1000)

    @model_validator(mode="after")
    def explicit_policy(self):
        if not self.owner_approved or self.expires_at.tzinfo is None:
            raise ValueError("Explicit approval and timezone-aware expiry are required")
        if set(self.selected) != set(DIMENSIONS) or any(not math.isfinite(v) or not 0 <= v <= 1 for v in self.selected.values()):
            raise ValueError("Every presentation dimension requires an owner-selected level in [0,1]")
        return self


OPERATIONS = {"adaptive.fit": Fit, "adaptive.review": Review}
CONSENTS = {name: "memory" for name in OPERATIONS}


@lru_cache(maxsize=256)
def _binomial_logs(n):
    return tuple(math.lgamma(n + 1)-math.lgamma(k + 1)-math.lgamma(n-k + 1) for k in range(n + 1))


def beta_cdf(x, a, b):
    """Integer-shape regularized beta CDF through the exact binomial identity."""
    if type(a) is not int or type(b) is not int or not 1 <= a <= 300 or not 1 <= b <= 300:
        raise ValueError("Beta shapes must be bounded positive integers")
    if not math.isfinite(x) or not 0 <= x <= 1:
        raise ValueError("Beta CDF argument must lie in [0,1]")
    if x == 0 or x == 1:
        return float(x)
    n, logs = a + b-1, _binomial_logs(a + b-1)
    lx, ly = math.log(x), math.log1p(-x)
    terms = [logs[k] + k * lx + (n-k) * ly for k in range(a, n + 1)]
    top = max(terms)
    return min(1., max(0., math.exp(top) * math.fsum(math.exp(v-top) for v in terms)))


def beta_quantile(probability, a, b):
    if not 0 < probability < 1:
        raise ValueError("Quantile probability must be inside (0,1)")
    lo, hi = 0., 1.
    for _ in range(56):
        middle = (lo + hi)/2
        if beta_cdf(middle, a, b) < probability:
            lo = middle
        else:
            hi = middle
    return (lo + hi)/2


def fit(request):
    tail = (1-request.credible_mass)/2
    result = {}
    for dimension in DIMENSIONS:
        rows = [o for o in request.observations if o.dimension == dimension]
        yes = sum(o.preferred_high for o in rows)
        a, b = request.prior_alpha + yes, request.prior_beta + len(rows)-yes
        result[dimension] = {"observations": len(rows), "high_choices": yes,
            "alpha": a, "beta": b, "posterior_mean": a/(a + b),
            "credible_interval": [beta_quantile(tail, a, b), beta_quantile(1-tail, a, b)],
            "supported_by_choices": bool(rows)}
    return {"dimensions": result, "credible_mass": request.credible_mass,
        "meaning": "Conditional preference estimates under a stationary independent Bernoulli model of explicit choices.",
        "mental_health_or_personality_inferred": False, "automatic_policy_activation": False}


async def _fit(sources, request):
    bindings = [await sources.quote(o.evidence) for o in request.observations]
    return {"version": VERSION, "request": request.model_dump(mode="json"),
            "source_bindings": bindings, "result": fit(request)}


async def load_fit(sources, identifier, digest):
    value = (await sources.get(identifier, "adaptive.fit"))["payload"]
    if sha(value) != digest:
        raise ValueError("Preference fit digest mismatch")
    expected = await _fit(sources, Fit.model_validate(value["request"]))
    if canonical(expected) != canonical(value):
        raise ValueError("Preference fit replay mismatch")
    return value


def reviewed_result(request):
    return {"selected": request.selected,
            "selection_basis": "explicit_owner_override",
            "suggested_word_budget": round(80 + 1420 * request.selected["detail"]),
            "requested_alternative_count": round(3 * request.selected["challenge"]),
            "offer_visual_summary": request.selected["visuals"] >= .5,
            "prefer_next_action_first": request.selected["pace"] >= .5,
            "epistemic_rule": "Preferences never authorize omission of uncertainty, material risk or citations.",
            "automatic_chat_override": False}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown adaptive preference operation")
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    request = OPERATIONS[operation].model_validate(payload)
    if isinstance(request, Fit):
        value = await _fit(sources, request)
        parents, kind = sorted({o.evidence.source_id for o in request.observations}, key=str), "adaptive.fit"
    else:
        fitted = await load_fit(sources, request.fit_id, request.fit_sha256)
        if request.expires_at > datetime.now(timezone.utc) + timedelta(days=90):
            raise ValueError("Preference review may last at most 90 days")
        ctx.require_valid_until(request.expires_at)
        value = {"version": VERSION, "request": request.model_dump(mode="json"),
            "fit_sha256": sha(fitted), "source_bindings": fitted["source_bindings"],
            "result": reviewed_result(request)}
        parents, kind = [request.fit_id], "adaptive.review"
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "kind": kind, "payload_sha256": sha(value), **value}


async def analysis_context(ctx, identifier):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    value = (await sources.get(identifier, "adaptive.review"))["payload"]
    request = Review.model_validate(value["request"])
    fitted = await load_fit(sources, request.fit_id, request.fit_sha256)
    expected = {"version": VERSION, "request": request.model_dump(mode="json"),
        "fit_sha256": sha(fitted), "source_bindings": fitted["source_bindings"],
        "result": reviewed_result(request)}
    if canonical(expected) != canonical(value):
        raise ValueError("Preference review replay mismatch")
    ctx.require_valid_until(request.expires_at)
    await sources.revalidate()
    return {"kind": "owner_selected_presentation_preferences", "result": value["result"],
        "posterior_uncertainty": fitted["result"], "source_bindings": value["source_bindings"],
        "assumptions": fitted["request"]["assumptions"], "computation_replayed": True,
        "psychometric_or_clinical_inference": False}
