"""Honest request throttling and advisory telemetry distribution-shift scoring.

No poisoned answers, covert fingerprinting or inferred malicious intent. The
statistical profile never authorizes an automatic ban; the live token bucket
enforces only an operator-defined, owner-scoped request rate.
"""
from __future__ import annotations

import asyncio
import math
from uuid import UUID

import numpy as np
from pydantic import StrictBool, Field, model_validator

from .documents import Request
from .frontier_common import Quote, Sources, save_replay_record, sha


TOKEN_BUCKET = """local tm=redis.call('TIME'); local now=tonumber(tm[1])*1000+math.floor(tonumber(tm[2])/1000)
local rate=tonumber(ARGV[1])/60000; local cap=tonumber(ARGV[2]); local old=redis.call('HMGET',KEYS[1],'tokens','seen')
local seen=tonumber(old[2]) or now; local tokens=math.min(cap,(tonumber(old[1]) or cap)+math.max(0,now-seen)*rate)
local allowed=0; local retry=0
if tokens>=1 then tokens=tokens-1; allowed=1 else retry=math.ceil((1-tokens)/rate) end
redis.call('HSET',KEYS[1],'tokens',tokens,'seen',math.max(seen,now))
redis.call('PEXPIRE',KEYS[1],math.ceil(2*cap/rate))
return {allowed,retry}"""


async def admit(redis, tenant, owner, refill_per_minute, burst):
    if type(refill_per_minute) is not int or type(burst) is not int or not 1 <= refill_per_minute <= 6000 or not 1 <= burst <= 100:
        raise ValueError("Invalid operator rate policy")
    # No prompt, device fingerprint or cross-owner identifier is stored here.
    key = f"shield:{{{tenant}}}:owner:{owner}"
    allowed, retry_ms = await asyncio.wait_for(redis.eval(TOKEN_BUCKET, 1, key, refill_per_minute, burst), .3)
    return {"allowed": bool(allowed), "retry_after_seconds": max(1, math.ceil(retry_ms/1000)) if not allowed else 0}


class Observation(Request):
    group: str = Field(min_length=1, max_length=80)
    values: list[float] = Field(min_length=1, max_length=8)
    evidence: Quote

    @model_validator(mode="after")
    def bounds(self):
        if any(abs(v) > 1e9 for v in self.values):
            raise ValueError("Traffic feature exceeds the model range")
        return self


class Fit(Request):
    features: list[str] = Field(min_length=1, max_length=8)
    training: list[Observation] = Field(min_length=16, max_length=128)
    calibration: list[Observation] = Field(min_length=16, max_length=128)
    false_alarm_fraction: float = Field(ge=.01, le=.2)
    covariance_shrinkage: float = Field(ge=.01, le=1)
    owner_reviewed_features: StrictBool


class Assess(Request):
    profile_id: UUID
    profile_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    observation: Observation


class Policy(Request):
    pass


OPERATIONS = {"shield.fit": Fit, "shield.assess": Assess, "shield.policy": Policy}
CONSENTS = {"shield.fit": "memory", "shield.assess": "memory"}


def fit(request: Fit):
    d = len(request.features)
    if not request.owner_reviewed_features or len(set(request.features)) != d or any(not n.strip() or len(n) > 80 for n in request.features):
        raise ValueError("Distinct, reviewed observable feature names are required")
    if any(len(row.values) != d for row in request.training+request.calibration):
        raise ValueError("Traffic observations have inconsistent dimensions")
    training_groups = {row.group for row in request.training}; heldout_groups = {row.group for row in request.calibration}
    if training_groups & heldout_groups or len(training_groups) != len(request.training) or len(heldout_groups) != len(request.calibration):
        raise ValueError("Training and calibration require distinct independent group identifiers")
    if {tuple(row.values) for row in request.training} & {tuple(row.values) for row in request.calibration}:
        raise ValueError("Calibration observations duplicate training feature vectors")
    x = np.array([row.values for row in request.training], dtype=float)
    mean = x.mean(axis=0); scale = x.std(axis=0, ddof=1)
    if np.any(scale < 1e-9):
        raise ValueError("Constant or nearly constant features need removal before fitting")
    z = (x-mean)/scale
    covariance = (z.T @ z)/(len(x)-1)
    covariance = (1-request.covariance_shrinkage)*covariance + request.covariance_shrinkage*np.eye(d)
    precision = np.linalg.inv(covariance)
    def score(values):
        distance = (np.array(values)-mean)/scale
        return max(0.0, float(distance @ precision @ distance))
    scores = sorted(score(row.values) for row in request.calibration)
    rank = math.ceil((len(scores)+1)*(1-request.false_alarm_fraction))
    if rank > len(scores):
        raise ValueError("Calibration set is too small for the requested false-alarm fraction")
    return {"features": request.features, "mean": mean.tolist(), "scale": scale.tolist(),
            "precision": precision.tolist(), "calibration_scores": scores, "threshold": scores[rank-1],
            "calibration_rank": rank, "claimed_population_error_guarantee": False,
            "method": "shrinkage_mahalanobis_split_calibration", "malicious_intent_inferred": False,
            "limits": "Coverage requires exchangeable independent observations; distribution shift is not proof of model extraction, poisoning, or abuse."}


def score(model, row):
    if len(row.values) != len(model["features"]):
        raise ValueError("Observation dimension mismatch")
    z = (np.array(row.values)-np.array(model["mean"]))/np.array(model["scale"])
    distance = max(0.0, float(z @ np.array(model["precision"]) @ z))
    calibration = model["calibration_scores"]
    p_value = (1+sum(x >= distance for x in calibration))/(len(calibration)+1)
    return {"squared_mahalanobis": distance, "threshold": model["threshold"], "tail_rank_p_value": p_value,
            "distribution_shift_flag": distance > model["threshold"], "action": "review_only",
            "malicious_intent_inferred": False, "poisoned_response_generated": False}


async def load(sources, identifier, expected):
    value = (await sources.get(identifier, "shield.profile"))["payload"]
    request = Fit.model_validate(value["request"])
    if sha(value) != expected or fit(request) != value["model"]:
        raise ValueError("Traffic profile replay mismatch")
    bindings = [await sources.quote(row.evidence) for row in request.training+request.calibration]
    if bindings != value["source_bindings"]:
        raise ValueError("Traffic profile evidence changed")
    return value


async def perform(ctx, operation, payload):
    request = OPERATIONS[operation].model_validate(payload)
    if isinstance(request, Policy):
        return {"refill_requests_per_minute": ctx.settings.chat_refill_per_minute,
                "maximum_burst_requests": ctx.settings.chat_burst,
                "algorithm": "redis_server_time_token_bucket", "scope": "tenant_and_authenticated_owner",
                "redis_failure": "deny_new_requests_with_503", "over_limit": "429_with_retry_after",
                "automatic_statistical_bans": False, "deceptive_answers": False}
    await ctx.require_consent("memory"); sources = Sources(ctx)
    if isinstance(request, Fit):
        model = fit(request)
        observations = request.training+request.calibration
        value = {"request": request.model_dump(mode="json"), "model": model,
                 "source_bindings": [await sources.quote(row.evidence) for row in observations]}
        kind, parents = "shield.profile", list({row.evidence.source_id for row in observations})
    else:
        profile = await load(sources, request.profile_id, request.profile_sha256)
        original = Fit.model_validate(profile["request"])
        if request.observation.group in {r.group for r in original.training+original.calibration}:
            raise ValueError("Assessment cannot reuse a training/calibration group")
        binding = await sources.quote(request.observation.evidence)
        value = {"request": request.model_dump(mode="json"), "result": score(profile["model"], request.observation), "source_bindings": [binding]}
        kind, parents = "shield.assessment", [request.profile_id, request.observation.evidence.source_id]
    await sources.revalidate()
    rid = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(rid), "kind": kind, "payload_sha256": sha(value), **value}


async def analysis_context(ctx, identifier):
    await ctx.require_consent("memory"); sources = Sources(ctx)
    value = (await sources.get(identifier, "shield.assessment"))["payload"]
    request = Assess.model_validate(value["request"])
    profile = await load(sources, request.profile_id, request.profile_sha256)
    if score(profile["model"], request.observation) != value["result"] or [await sources.quote(request.observation.evidence)] != value["source_bindings"]:
        raise ValueError("Traffic assessment replay mismatch")
    await sources.revalidate()
    return {"result": value["result"], "feature_names": profile["model"]["features"],
            "limits": profile["model"]["limits"], "source_bindings": value["source_bindings"]}
