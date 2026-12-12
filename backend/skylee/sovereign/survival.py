"""Dated right-censoring analysis for reviewed concept-version cohorts.

The fitted event is the owner's declared obsolescence event. Independent
censoring, cohort comparability and a Weibull lifetime are modeling assumptions,
not consequences of a document being uploaded or a citation being valid.
"""
from __future__ import annotations

import asyncio
from datetime import datetime
import json
import math
from uuid import UUID

import numpy as np
from pydantic import Field, StrictBool, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, save_replay_record, sha

VERSION = "dated-censored-survival-v1"
SCOPE = "Descriptive Kaplan-Meier and conditional Weibull forecasts for a reviewed cohort; no exact obsolescence date, causal effect, legal update, or calibrated out-of-domain forecast."


def strict_json(text):
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON field in a numerical observation")
            result[key] = value
        return result
    return json.loads(text, object_pairs_hook=object_pairs, parse_constant=lambda value: (_ for _ in ()).throw(ValueError("Non-finite JSON number")))


class Lifetime(Request):
    item: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")
    started_at: datetime
    ended_at: datetime
    obsolete: StrictBool

    @model_validator(mode="after")
    def dated(self):
        if self.started_at.tzinfo is None or self.ended_at.tzinfo is None:
            raise ValueError("Lifetime timestamps require time zones")
        days = (self.ended_at-self.started_at).total_seconds()/86400
        if not 1/86400 <= days <= 36525:
            raise ValueError("Lifetime must be between one second and one hundred years")
        return self


class Fit(Request):
    observations: list[Quote] = Field(min_length=4, max_length=128)
    as_of: datetime
    event_definition: str = Field(min_length=20, max_length=2000)
    cohort_definition: str = Field(min_length=20, max_length=2000)
    assumptions: str = Field(min_length=20, max_length=3000)
    owner_approved: StrictBool
    independent_censoring_approved: StrictBool

    @model_validator(mode="after")
    def approved(self):
        if not self.owner_approved or not self.independent_censoring_approved or self.as_of.tzinfo is None:
            raise ValueError("An aware cutoff and reviewed cohort/censoring assumptions are required")
        if sum(len(q.text.encode()) for q in self.observations) > 32000:
            raise ValueError("Survival source quote budget exceeded")
        return self


class Forecast(Request):
    fit_id: UUID
    current_age_days: float = Field(ge=0, le=36525)
    horizons_days: list[float] = Field(min_length=1, max_length=12)

    @model_validator(mode="after")
    def horizons(self):
        if any(not 1/86400 <= value <= 36525 for value in self.horizons_days) or len(set(self.horizons_days)) != len(self.horizons_days):
            raise ValueError("Forecast horizons must be distinct and between one second and one hundred years")
        if 0 < self.current_age_days < 1/86400:
            raise ValueError("A nonzero current age must be at least one second")
        return self


OPERATIONS = {"survival.fit": Fit, "survival.forecast": Forecast}
CONSENTS = {operation: "memory" for operation in OPERATIONS}


def lifetimes(request: Fit):
    rows = [Lifetime.model_validate(strict_json(q.text)) for q in request.observations]
    if len({row.item for row in rows}) != len(rows):
        raise ValueError("Each cohort item must appear exactly once")
    if any(row.ended_at > request.as_of for row in rows):
        raise ValueError("A lifetime ends after the declared observation cutoff")
    return rows


def km(values: list[tuple[float, bool]]) -> dict:
    at_risk, survival, greenwood, rows, median = len(values), 1.0, 0.0, [], None
    for time in sorted({t for t, _ in values}):
        events = sum(t == time and event for t, event in values)
        censored = sum(t == time and not event for t, event in values)
        survival *= 1-events/at_risk
        if events and at_risk > events:
            greenwood += events/(at_risk*(at_risk-events))
        if 0 < survival < 1:
            center = math.log(-math.log(survival))
            se = math.sqrt(greenwood)/abs(math.log(survival))
            low = math.exp(-math.exp(min(700, center+1.95996398454*se)))
            high = math.exp(-math.exp(max(-700, center-1.95996398454*se)))
            interval_status = "asymptotic_log_log_greenwood"
        else:
            low = high = survival
            interval_status = "degenerate_boundary_not_finite_sample_certainty"
        if median is None and survival <= .5:
            median = time
        rows.append({"days": time, "at_risk": at_risk, "events": events, "censored": censored,
            "survival": survival, "interval_95": [low, high], "interval_method": interval_status})
        at_risk -= events+censored
    return {"steps": rows, "median_days": median,
        "tail_beyond_last_observation_identified": False,
        "ties": "Event probability uses the full risk set before tied censoring"}


def weibull(values: list[tuple[float, bool]]) -> dict:
    """Profile the scale analytically and solve the monotone shape score."""
    if not 4 <= len(values) <= 128 or any(type(event) is not bool or not math.isfinite(t) or not 0 < t <= 36525 for t, event in values):
        raise ValueError("Invalid bounded right-censored sample")
    logs = np.log(np.asarray([t for t, _ in values], dtype=float))
    event = np.asarray([event for _, event in values], dtype=bool)
    failures = int(event.sum())
    unavailable = {"available": False, "method": "right_censored_weibull_profile_mle"}
    if failures < 3:
        return {**unavailable, "reason": "At least three observed events are required for the parametric report"}
    observed_mean = float(logs[event].mean())
    maximum = float(logs.max())

    def score(shape):
        weights = np.exp(shape*(logs-maximum))
        return 1/shape+observed_mean-float(weights@logs/weights.sum())

    lo, hi = .05, 20.0
    if score(lo) <= 0 or score(hi) >= 0:
        return {**unavailable, "reason": "No interior shape optimum within the disclosed [0.05, 20] parameter range"}
    for _ in range(100):
        middle = (lo+hi)/2
        if score(middle) > 0:
            lo = middle
        else:
            hi = middle
    shape = (lo+hi)/2
    log_scale = maximum+math.log(float(np.exp(shape*(logs-maximum)).sum())/failures)/shape
    if not -30 < log_scale < 30:
        return {**unavailable, "reason": "Scale estimate is outside the finite reporting range"}
    scale = math.exp(log_scale)
    z = logs-log_scale
    powers = np.exp(shape*z)
    loglik = failures*math.log(shape)+(shape-1)*float(logs[event].sum())-failures*shape*log_scale-float(powers.sum())
    information = np.asarray([[shape**2*float(powers.sum()), -shape**2*float(powers@z)],
        [-shape**2*float(powers@z), failures+shape**2*float(powers@(z*z))]])
    if not np.isfinite(information).all() or np.linalg.eigvalsh(information).min() <= 1e-10 or np.linalg.cond(information) > 1e10:
        return {**unavailable, "reason": "Observed information is singular or poorly conditioned"}
    covariance = np.linalg.inv(information)
    parameter_ci = {}
    for name, estimate, variance in (("scale_days", scale, covariance[0, 0]), ("shape", shape, covariance[1, 1])):
        delta = 1.95996398454*math.sqrt(float(variance))
        parameter_ci[name] = [math.exp(max(-700, math.log(estimate)-delta)), math.exp(min(700, math.log(estimate)+delta))]
    return {"available": True, "method": "right_censored_weibull_profile_mle", "shape": shape, "scale_days": scale,
        "shape_search_interval": [.05, 20.0], "profile_score_residual": abs(score(shape)),
        "log_likelihood": loglik, "aic": 4-2*loglik,
        "median_days": scale*math.log(2)**(1/shape), "parameter_intervals_95": parameter_ci,
        "log_parameter_covariance": covariance.tolist(), "covariance_order": ["log_scale_days", "log_shape"],
        "uncertainty_method": "Asymptotic observed-information log-parameter intervals; small-sample bias remains",
        "events": failures, "censored": len(values)-failures}


def fit(request: Fit) -> dict:
    rows = lifetimes(request)
    values = [((row.ended_at-row.started_at).total_seconds()/86400, row.obsolete) for row in rows]
    return {"cohort_size": len(values), "events": sum(event for _, event in values),
        "observed_days_range": [min(t for t, _ in values), max(t for t, _ in values)],
        "kaplan_meier": km(values), "weibull": weibull(values),
        "cohort_definition": request.cohort_definition, "event_definition": request.event_definition,
        "as_of": request.as_of.isoformat(), "event_semantics_independently_verified": False}


def forecast(request: Forecast, fitted: dict) -> dict:
    model = fitted["weibull"]
    if not model["available"]:
        raise ValueError("This cohort has no identified interior Weibull fit")
    shape, scale = model["shape"], model["scale_days"]
    covariance = np.asarray(model["log_parameter_covariance"])
    age = request.current_age_days
    log_age = math.log(age/scale) if age else 0
    if age and shape*log_age > 690:
        raise ValueError("Current age exceeds the finite hazard range")
    ya = math.exp(shape*log_age) if age else 0
    results = []
    for horizon in sorted(request.horizons_days):
        lb = math.log((age+horizon)/scale)
        if shape*lb > 690:
            raise ValueError("Forecast horizon exceeds the finite hazard range")
        yb = math.exp(shape*lb)
        delta = yb-ya
        if not delta > 0 or not math.isfinite(delta):
            raise ValueError("Conditional horizon exceeds numerical precision; use a coarser age/horizon scale")
        gradient = np.asarray([-shape*delta, shape*(yb*lb-ya*log_age)])/delta
        se = math.sqrt(max(0.0, float(gradient@covariance@gradient)))
        bound = 1.95996398454*se
        low_delta = math.exp(max(-700, math.log(delta)-bound))
        high_delta = math.exp(min(700, math.log(delta)+bound))
        results.append({"horizon_days": horizon, "conditional_event_probability": -math.expm1(-delta),
            "interval_95": [-math.expm1(-low_delta), -math.expm1(-high_delta)],
            "extrapolates_beyond_observed_followup": age+horizon > fitted["observed_days_range"][1]})
    return {"current_age_days": age, "horizons": results,
        "conditioning": "No declared obsolescence event has occurred through the current age",
        "uncertainty": "Delta-method intervals on log cumulative-hazard increment; excludes model, censoring and domain shift uncertainty",
        "automatic_migration_or_policy_change": False}


async def replay(sources, identifier):
    record = await sources.get(identifier, "survival.fit")
    request = Fit.model_validate(record["payload"]["request"])
    bindings = [await sources.quote(q) for q in request.observations]
    value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings,
        "result": await asyncio.to_thread(fit, request), "scope": SCOPE}
    if canonical(value) != canonical(record["payload"]):
        raise ValueError("Survival fit differs from the dated source-bound computation")
    return value


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown survival operation")
    await ctx.require_consent("memory")
    request = OPERATIONS[operation].model_validate(payload)
    sources = Sources(ctx)
    if isinstance(request, Fit):
        bindings = [await sources.quote(q) for q in request.observations]
        result = await asyncio.to_thread(fit, request)
        kind, parents = "survival.fit", [q.source_id for q in request.observations]
    else:
        fitted = await replay(sources, request.fit_id)
        bindings = fitted["source_bindings"]
        result = {**forecast(request, fitted["result"]), "fit_payload_sha256": sha(fitted)}
        kind, parents = "survival.forecast", [request.fit_id]
    value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings, "result": result, "scope": SCOPE}
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "payload_sha256": sha(value), **value}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    record = await sources.get(record_id)
    if record["kind"] == "survival.fit":
        value = await replay(sources, UUID(str(record_id)))
        fitted = value
        result = {key: val for key, val in value["result"].items() if key != "kaplan_meier"}
        result["weibull"] = {key: val for key, val in result["weibull"].items() if key != "log_parameter_covariance"}
    elif record["kind"] == "survival.forecast":
        request = Forecast.model_validate(record["payload"]["request"])
        fitted = await replay(sources, request.fit_id)
        result = {**forecast(request, fitted["result"]), "fit_payload_sha256": sha(fitted)}
        value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": fitted["source_bindings"], "result": result, "scope": SCOPE}
        if canonical(value) != canonical(record["payload"]):
            raise ValueError("Survival forecast differs from recomputation")
    else:
        raise ValueError("Not a survival computation")
    await sources.revalidate()
    return {"record_id": str(record_id), "kind": record["kind"], "result": result,
        "model_assumptions": {key: fitted["request"][key] for key in ("event_definition", "cohort_definition", "as_of", "assumptions")},
        "fit_parameters": {key: val for key, val in fitted["result"]["weibull"].items() if key != "log_parameter_covariance"},
        "source_bindings": value["source_bindings"], "scope": SCOPE,
        "verification": {"deterministic_replay_matches": True, "sources_revalidated": True}}
