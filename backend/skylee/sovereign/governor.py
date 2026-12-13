"""Explicit presentation control over a declared two-dimensional linear model.

This is finite-horizon discrete LQR followed by bounded action projection, not
an estimator of a person's psychological or neurological state. Reviews are
owner-authored preferences; they are never silently installed into chat.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import UUID

from pydantic import Field, StrictBool, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, save_replay_record, sha

VERSION = "declared-presentation-lqr-v1"
AXES = ("detail", "challenge")


class Levels(Request):
    detail: float = Field(ge=0, le=1)
    challenge: float = Field(ge=0, le=1)

    def vector(self):
        return [self.detail, self.challenge]


class Plan(Request):
    observed: Levels
    target: Levels
    persistence: Levels = Field(default_factory=lambda: Levels(detail=.85, challenge=.85))
    control_effect: Levels = Field(default_factory=lambda: Levels(detail=.5, challenge=.5))
    state_weights: Levels = Field(default_factory=lambda: Levels(detail=1, challenge=1))
    action_penalty: float = Field(default=.25, ge=.01, le=10)
    max_adjustment: float = Field(default=.25, gt=0, le=.5)
    horizon: int = Field(default=5, ge=1, le=20)
    observation: Quote
    assumptions: str = Field(min_length=20, max_length=2000)
    owner_declared_observations: StrictBool

    @model_validator(mode="after")
    def approved(self):
        if not self.owner_declared_observations:
            raise ValueError("The owner must explicitly declare these observations")
        if min(self.control_effect.vector()) <= 0 or min(self.state_weights.vector()) <= 0:
            raise ValueError("Control effects and state penalties must be positive")
        return self


class Review(Request):
    plan_id: UUID
    plan_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    selected: Levels
    expires_at: datetime
    owner_approved: StrictBool
    note: str = Field(min_length=10, max_length=1000)

    @model_validator(mode="after")
    def approved(self):
        if not self.owner_approved or self.expires_at.tzinfo is None:
            raise ValueError("Explicit owner review and a timezone-aware expiry are required")
        return self


OPERATIONS = {"governor.plan": Plan, "governor.review": Review}
CONSENTS = {name: "memory" for name in OPERATIONS}


def policy(levels: Levels) -> dict:
    return {"detail": levels.detail, "challenge": levels.challenge,
            "suggested_word_budget": round(80 + 1420 * levels.detail),
            "requested_alternative_count": round(3 * levels.challenge),
            "epistemic_rule": "Preserve uncertainty, material risks and exact citations regardless of brevity.",
            "automatic_chat_override": False}


def solve(request: Plan) -> dict:
    a, b, q = request.persistence.vector(), request.control_effect.vector(), request.state_weights.vector()
    x = [v-t for v, t in zip(request.observed.vector(), request.target.vector())]
    target = request.target.vector()
    p = q.copy()
    gains = []
    for _ in range(request.horizon):
        k = [bb * pp * aa / (request.action_penalty + bb * bb * pp) for aa, bb, pp in zip(a, b, p)]
        p = [qq + aa * aa * pp - aa * pp * bb * kk for aa, bb, qq, pp, kk in zip(a, b, q, p, k)]
        gains.append(k)
    gains.reverse()
    lower_bound = sum(pp * xx * xx for pp, xx in zip(p, x))
    path, objective, saturated = [], 0., False
    for step, k in enumerate(gains):
        unconstrained = [-kk * xx for kk, xx in zip(k, x)]
        action = []
        for j, u in enumerate(unconstrained):
            # Preserve the declared normalized range, in addition to the action
            # limit. Zero is feasible since persistence lies in [0,1].
            lo = max(-request.max_adjustment, (-target[j]-a[j]*x[j])/b[j])
            hi = min(request.max_adjustment, (1-target[j]-a[j]*x[j])/b[j])
            action.append(min(hi, max(lo, u)))
        saturated |= any(abs(v-u) > 1e-12 for v, u in zip(action, unconstrained))
        objective += sum(qq * xx * xx + request.action_penalty * u * u for qq, xx, u in zip(q, x, action))
        x = [aa * xx + bb * u for aa, bb, xx, u in zip(a, b, x, action)]
        levels = [max(0., min(1., t + xx)) for t, xx in zip(target, x)]
        path.append({"step": step + 1, "actions": dict(zip(AXES, action)), "predicted": dict(zip(AXES, levels))})
    objective += sum(qq * xx * xx for qq, xx in zip(q, x))
    return {"path": path, "quadratic_model_cost": objective,
            "unconstrained_cost_lower_bound": lower_bound,
            "projected_actions": saturated,
            "optimal_for_declared_model": not saturated,
            "suggested": policy(Levels.model_validate(path[0]["predicted"])),
            "method": "finite_horizon_diagonal_discrete_LQR_then_feasible_action_projection",
            "human_state_inferred": False, "real_world_effectiveness_validated": False}


async def _plan(sources, request):
    binding = await sources.quote(request.observation)
    return {"version": VERSION, "request": request.model_dump(mode="json"),
            "source_bindings": [binding], "result": solve(request)}


async def _load_plan(sources, identifier, digest):
    record = await sources.get(identifier, "governor.plan")
    value = record["payload"]
    if sha(value) != digest:
        raise ValueError("Governor plan digest mismatch")
    expected = await _plan(sources, Plan.model_validate(value["request"]))
    if canonical(expected) != canonical(value):
        raise ValueError("Governor plan replay mismatch")
    return value


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown governor operation")
    await ctx.require_consent("memory")
    request = OPERATIONS[operation].model_validate(payload)
    sources = Sources(ctx)
    if isinstance(request, Plan):
        value = await _plan(sources, request)
        parents, kind = [request.observation.source_id], "governor.plan"
    else:
        plan = await _load_plan(sources, request.plan_id, request.plan_sha256)
        if request.expires_at > datetime.now(timezone.utc) + timedelta(days=30):
            raise ValueError("Presentation review may last at most 30 days")
        ctx.require_valid_until(request.expires_at)
        value = {"version": VERSION, "request": request.model_dump(mode="json"),
                 "plan_sha256": sha(plan), "source_bindings": plan["source_bindings"],
                 "result": policy(request.selected), "owner_reviewed": True}
        parents, kind = [request.plan_id], "governor.review"
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "kind": kind, "payload_sha256": sha(value), **value}


async def analysis_context(ctx, identifier):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    record = await sources.get(identifier, "governor.review")
    value = record["payload"]
    request = Review.model_validate(value["request"])
    plan = await _load_plan(sources, request.plan_id, request.plan_sha256)
    expected = {"version": VERSION, "request": request.model_dump(mode="json"),
                "plan_sha256": sha(plan), "source_bindings": plan["source_bindings"],
                "result": policy(request.selected), "owner_reviewed": True}
    if canonical(expected) != canonical(value):
        raise ValueError("Reviewed governor policy differs from its recorded owner choices")
    ctx.require_valid_until(request.expires_at)
    await sources.revalidate()
    return {"kind": "owner_presentation_preferences", "result": value["result"],
            "source_bindings": value["source_bindings"], "assumptions": plan["request"]["assumptions"],
            "meaning": "Explicit owner presentation choices; never omit facts, uncertainty or safety information.",
            "psychological_diagnosis": False, "computation_replayed": True}
