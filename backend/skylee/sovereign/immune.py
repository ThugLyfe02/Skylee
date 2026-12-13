"""Owner-approved finite anomaly detectors with separated calibration/validation.

These detectors score an explicit feature encoding. They do not identify every
attack, rewrite code, or establish that an anomalous observation is malicious.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from fractions import Fraction
import json
import math
from typing import Literal
from uuid import UUID

import numpy as np
from pydantic import Field, StrictBool, StrictInt, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, sha, save_replay_record

KEY = r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$"
VERSION = "finite-negative-selection-conformal-v1"
SCOPE = "Advisory anomaly scores for an owner-approved numeric feature distribution; no maliciousness, zero-day detection, or unconditional false-positive guarantee."


class Feature(Request):
    name: str = Field(pattern=KEY)
    unit: str = Field(min_length=1, max_length=100)
    lower: float = Field(ge=-1e6, le=1e6)
    upper: float = Field(ge=-1e6, le=1e6)

    @model_validator(mode="after")
    def range(self):
        if self.upper-self.lower < 1e-6:
            raise ValueError("Feature ranges must be explicit and nondegenerate")
        return self


class Observation(Request):
    sample_id: str = Field(pattern=KEY)
    group_id: str = Field(pattern=KEY)
    evidence: Quote


class LabeledObservation(Observation):
    label: Literal["normal", "anomaly"] = "normal"


class Fit(Request):
    features: list[Feature] = Field(min_length=1, max_length=16)
    training: list[LabeledObservation] = Field(min_length=4, max_length=64)
    calibration: list[LabeledObservation] = Field(min_length=4, max_length=80)
    heldout: list[LabeledObservation] = Field(min_length=10, max_length=80)
    prototype_count: StrictInt = Field(default=8, ge=1, le=16)
    detector_count: StrictInt = Field(default=16, ge=0, le=32)
    detector_radius: float = Field(default=.08, ge=.005, le=1)
    detector_weight: float = Field(default=.25, ge=0, le=1)
    candidate_budget: StrictInt = Field(default=1000, ge=1, le=2000)
    random_seed: StrictInt = Field(default=0, ge=0, le=4294967295)
    false_positive_target: float = Field(default=.05, ge=.01, le=.25)
    maximum_heldout_fpr_upper: float = Field(default=.2, gt=0, le=.5)
    assumptions: str = Field(min_length=20, max_length=4000)
    owner_approved: StrictBool

    @model_validator(mode="after")
    def separation(self):
        observations = self.training+self.calibration+self.heldout
        if not self.owner_approved or len(observations) > 192 or len({f.name for f in self.features}) != len(self.features):
            raise ValueError("Approve distinct feature definitions and at most 192 observations")
        if len({o.sample_id for o in observations}) != len(observations):
            raise ValueError("Every observation needs a distinct stable sample identity")
        if any(o.label != "normal" for o in self.training+self.calibration):
            raise ValueError("Training and calibration must contain explicitly labeled normal data")
        splits = [self.training, self.calibration, self.heldout]
        for i, left in enumerate(splits):
            for right in splits[i+1:]:
                if {o.group_id for o in left} & {o.group_id for o in right} or {o.evidence.source_id for o in left} & {o.evidence.source_id for o in right}:
                    raise ValueError("Training, calibration and heldout must use disjoint source records and source groups")
        if len({o.group_id for o in self.training}) < 4 or len({o.group_id for o in self.heldout if o.label == "normal"}) < 10:
            raise ValueError("At least four normal training groups and ten normal heldout groups are required")
        labels = {}
        for observation in self.heldout:
            if labels.setdefault(observation.group_id, observation.label) != observation.label:
                raise ValueError("Heldout labels must agree within a source group")
        groups = len({o.group_id for o in self.calibration})
        if quantile_index(groups, self.false_positive_target) > groups:
            raise ValueError("More independent normal calibration groups are needed for a finite threshold")
        if len({o.evidence.source_id for o in observations}) > 32 or sum(len(o.evidence.text.encode()) for o in observations) > 32000:
            raise ValueError("Feature evidence budget exceeded")
        return self


class Activate(Request):
    fit_id: UUID
    fit_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    owner_approved: StrictBool
    review: str = Field(min_length=20, max_length=2000)
    expires_after_days: StrictInt = Field(default=7, ge=1, le=30)

    @model_validator(mode="after")
    def approved(self):
        if not self.owner_approved:
            raise ValueError("Explicit owner approval is required before advisory detector activation")
        return self


class Detect(Request):
    profile_id: UUID
    observations: list[Observation] = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def bounded(self):
        if len({o.sample_id for o in self.observations}) != len(self.observations) or sum(len(o.evidence.text.encode()) for o in self.observations) > 16000:
            raise ValueError("Inference observations need distinct IDs and bounded feature evidence")
        return self


OPERATIONS = {"immune.fit": Fit, "immune.activate": Activate, "immune.detect": Detect}
CONSENTS = {operation: "memory" for operation in OPERATIONS}
CONDITIONAL_CONSENTS = {"immune.fit": {"training": ["training", "calibration", "heldout"]}}


def required_consents(operation, payload):
    return ["training"] if operation == "immune.fit" else []


def quantile_index(groups: int, alpha: float) -> int:
    fraction = (groups+1)*(1-Fraction(str(alpha)))
    return (fraction.numerator+fraction.denominator-1)//fraction.denominator


def parse_features(text: str, features: list[Feature], *, require_domain: bool) -> tuple[list[float], bool]:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("Duplicate JSON feature names are not allowed")
            result[key] = value
        return result
    def reject_constant(_):
        raise ValueError("Feature JSON must contain finite values")
    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_constant=reject_constant)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Every feature quote must be an exact numeric JSON object") from exc
    if not isinstance(value, dict) or set(value) != {f.name for f in features}:
        raise ValueError("Feature evidence must contain exactly the approved feature schema")
    row, outside = [], False
    for feature in features:
        number = value[feature.name]
        if type(number) not in (int, float) or abs(number) > 1e9 or not math.isfinite(number):
            raise ValueError("Feature values must be bounded finite JSON numbers")
        outside |= not feature.lower <= number <= feature.upper
        row.append((float(number)-feature.lower)/(feature.upper-feature.lower))
    if require_domain and outside:
        raise ValueError("Training, calibration and heldout features must be inside their approved domain")
    return row, outside


async def bind_observations(sources: Sources, observations, features, *, require_domain):
    rows, bindings, outside = [], [], []
    for observation in observations:
        bindings.append(await sources.quote(observation.evidence))
        row, flag = parse_features(observation.evidence.text, features, require_domain=require_domain)
        rows.append(row)
        outside.append(flag)
    return np.asarray(rows, dtype=np.float64), bindings, outside


def rms_distance(left: np.ndarray, right: np.ndarray) -> np.ndarray:
    return np.sqrt(np.mean((left[:, None, :]-right[None, :, :])**2, axis=2))


def select_model(training: np.ndarray, request: Fit) -> dict:
    order = sorted(range(len(request.training)), key=lambda i: request.training[i].sample_id)
    data = training[order]
    first = int(np.argmin(np.mean((data-data.mean(axis=0))**2, axis=1)))
    selected = [first]
    while len(selected) < min(request.prototype_count, len(data)):
        nearest = rms_distance(data, data[selected]).min(axis=1)
        candidate = int(np.argmax(nearest))
        if nearest[candidate] <= 1e-14:
            break
        selected.append(candidate)
    generator = np.random.default_rng(request.random_seed)
    detectors, attempted = [], 0
    while len(detectors) < request.detector_count and attempted < request.candidate_budget:
        candidate = generator.random((1, training.shape[1]))
        attempted += 1
        if float(rms_distance(candidate, data).min()) <= request.detector_radius+1e-12:
            continue
        if detectors and float(rms_distance(candidate, np.asarray(detectors)).min()) <= request.detector_radius/2:
            continue
        detectors.append(candidate[0].tolist())
    centers = np.asarray(detectors, dtype=np.float64).reshape(-1, training.shape[1])
    if len(centers) and float(rms_distance(data, centers).min()) <= request.detector_radius:
        raise ValueError("Negative-selection self-exclusion check failed")
    return {"prototypes": data[selected].tolist(), "detectors": detectors,
        "detector_radius": request.detector_radius, "detector_weight": request.detector_weight,
        "candidate_attempts": attempted, "requested_detector_count": request.detector_count,
        "self_exclusion_verified": True, "unknown_space_coverage_verified": False}


def scores(rows: np.ndarray, model: dict) -> tuple[np.ndarray, list[int]]:
    nearest = rms_distance(rows, np.asarray(model["prototypes"], dtype=np.float64)).min(axis=1)
    if not model["detectors"]:
        return nearest, [0]*len(rows)
    distances = rms_distance(rows, np.asarray(model["detectors"], dtype=np.float64))
    activation = np.maximum(0.0, 1-distances.min(axis=1)/model["detector_radius"])
    return nearest+model["detector_weight"]*activation, (distances < model["detector_radius"]).sum(axis=1).tolist()


def group_scores(observations, values) -> dict[str, float]:
    result = {}
    for observation, value in zip(observations, values):
        result[observation.group_id] = max(result.get(observation.group_id, -math.inf), float(value))
    return dict(sorted(result.items()))


def wilson_interval(successes: int, total: int) -> list[float]:
    if not 0 <= successes <= total or total < 1:
        raise ValueError("Wilson interval requires an observed nonempty finite sample")
    z = 1.959963984540054
    p, denominator = successes/total, 1+z*z/total
    center = (p+z*z/(2*total))/denominator
    half = z*math.sqrt(p*(1-p)/total+z*z/(4*total*total))/denominator
    return [max(0.0, center-half), min(1.0, center+half)]


def fit_model(request: Fit, training: np.ndarray, calibration: np.ndarray, heldout: np.ndarray) -> dict:
    expected = (len(request.features),)
    for rows, observations in ((training, request.training), (calibration, request.calibration), (heldout, request.heldout)):
        if rows.shape != (len(observations), *expected) or not np.isfinite(rows).all() or (rows < 0).any() or (rows > 1).any():
            raise ValueError("Fit requires normalized, bounded data for each admitted split")
    model = select_model(training, request)
    calibration_scores = sorted(group_scores(request.calibration, scores(calibration, model)[0]).values())
    rank = quantile_index(len(calibration_scores), request.false_positive_target)
    if not 1 <= rank <= len(calibration_scores):
        raise ValueError("Calibration cannot yield the requested finite threshold")
    threshold = calibration_scores[rank-1]
    validation_scores = group_scores(request.heldout, scores(heldout, model)[0])
    labels = {o.group_id: o.label for o in request.heldout}
    normal = [score for group, score in validation_scores.items() if labels[group] == "normal"]
    anomalous = [score for group, score in validation_scores.items() if labels[group] == "anomaly"]
    false_positives = sum(score > threshold for score in normal)
    interval = wilson_interval(false_positives, len(normal))
    true_positives = sum(score > threshold for score in anomalous)
    validation = {"normal_groups": len(normal), "false_positive_groups": false_positives,
        "observed_false_positive_rate": false_positives/len(normal), "fpr_wilson_95_interval": interval,
        "anomalous_groups": len(anomalous), "true_positive_groups": true_positives,
        "observed_true_positive_rate": true_positives/len(anomalous) if anomalous else None,
        "maximum_heldout_fpr_upper": request.maximum_heldout_fpr_upper,
        "activation_gate_passed": interval[1] <= request.maximum_heldout_fpr_upper,
        "group_scores": validation_scores,
        "heldout_independence_owner_asserted": True, "independent_external_certification": False}
    return {"model": model, "calibration": {"group_scores": calibration_scores, "group_count": len(calibration_scores),
        "quantile_rank_one_based": rank, "threshold": threshold, "target_alpha": request.false_positive_target,
        "decision_rule": "group_max_score > threshold; equal scores are not flagged",
        "exchangeability_and_group_definition_required": True, "exchangeability_verified": False},
        "validation": validation, "numpy_version": np.__version__, "automatically_activated": False}


async def fit_value(sources: Sources, request: Fit):
    arrays, bindings = [], {}
    for name in ("training", "calibration", "heldout"):
        data, quotes, _ = await bind_observations(sources, getattr(request, name), request.features, require_domain=True)
        arrays.append(data)
        bindings[name] = quotes
    return {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings,
        "result": await asyncio.to_thread(fit_model, request, *arrays), "scope": SCOPE}


async def load_fit(sources: Sources, identifier: UUID):
    value = (await sources.get(identifier, "immune.fit"))["payload"]
    expected = await fit_value(sources, Fit.model_validate(value["request"]))
    if canonical(value) != canonical(expected):
        raise ValueError("Stored anomaly fit differs from source-bound calibration replay")
    return value


def profile_value(request: Activate, fit: dict, created_at: datetime):
    if created_at.tzinfo is None:
        raise ValueError("Profile creation time must be timezone-aware")
    if sha(fit) != request.fit_sha256 or not fit["result"]["validation"]["activation_gate_passed"]:
        raise ValueError("Activation requires the approved fit digest and a passing heldout bound")
    return {"version": VERSION, "request": request.model_dump(mode="json"),
        "created_at": created_at.isoformat(), "expires_at": (created_at+timedelta(days=request.expires_after_days)).isoformat(),
        "fit_sha256": sha(fit), "model_sha256": sha(fit["result"]["model"]), "advisory_only": True, "scope": SCOPE}


async def load_profile(sources: Sources, identifier: UUID):
    value = (await sources.get(identifier, "immune.profile"))["payload"]
    request = Activate.model_validate(value["request"])
    expiry = datetime.fromisoformat(value["expires_at"])
    sources.ctx.require_valid_until(expiry)
    fit = await load_fit(sources, request.fit_id)
    expected = profile_value(request, fit, datetime.fromisoformat(value["created_at"]))
    if canonical(value) != canonical(expected):
        raise ValueError("Anomaly profile differs from its approved fit, policy or lifetime")
    sources.ctx.require_valid_until(expiry)
    return value, fit


def detect_scores(request: Detect, fit: dict, rows: np.ndarray, outside: list[bool]):
    observation_scores, hits = scores(rows, fit["result"]["model"])
    grouped = group_scores(request.observations, observation_scores)
    calibration = fit["result"]["calibration"]
    reference = calibration["group_scores"]
    groups = []
    for group, score in grouped.items():
        domain_mismatch = any(flag for observation, flag in zip(request.observations, outside) if observation.group_id == group)
        groups.append({"group_id": group, "score": score, "threshold": calibration["threshold"],
            "calibration_rank_p_value": (1+sum(value >= score for value in reference))/(len(reference)+1),
            "flagged": score > calibration["threshold"], "out_of_calibration_domain": domain_mismatch,
            "statistical_bound_applies_without_assumptions": False})
    return {"groups": groups, "observations": [{"sample_id": observation.sample_id, "group_id": observation.group_id,
        "score": float(score), "negative_selection_detector_hits": count, "out_of_calibration_domain": flag}
        for observation, score, count, flag in zip(request.observations, observation_scores, hits, outside)],
        "flagged_groups": sum(group["flagged"] for group in groups), "automated_block_or_code_change": False,
        "advisory_only": True}


async def detect_value(sources: Sources, request: Detect):
    profile, fit = await load_profile(sources, request.profile_id)
    features = [Feature.model_validate(value) for value in fit["request"]["features"]]
    rows, bindings, outside = await bind_observations(sources, request.observations, features, require_domain=False)
    result = await asyncio.to_thread(detect_scores, request, fit, rows, outside)
    sources.ctx.require_valid_until(datetime.fromisoformat(profile["expires_at"]))
    return {"version": VERSION, "request": request.model_dump(mode="json"), "profile_sha256": sha(profile),
        "source_bindings": bindings, "result": result,
        "calibration_assumptions": fit["request"]["assumptions"], "scope": SCOPE}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown anomaly operation")
    await ctx.require_consent("memory")
    if operation == "immune.fit":
        await ctx.require_consent("training")
    request, sources = OPERATIONS[operation].model_validate(payload), Sources(ctx)
    if isinstance(request, Fit):
        value = await fit_value(sources, request)
        parents = [o.evidence.source_id for o in request.training+request.calibration+request.heldout]
        kind = "immune.fit"
    elif isinstance(request, Activate):
        fit = await load_fit(sources, request.fit_id)
        value = profile_value(request, fit, datetime.now(timezone.utc))
        ctx.require_valid_until(datetime.fromisoformat(value["expires_at"]))
        parents, kind = [request.fit_id], "immune.profile"
    else:
        value = await detect_value(sources, request)
        parents, kind = [request.profile_id, *(o.evidence.source_id for o in request.observations)], "immune.detection"
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "payload_sha256": sha(value), **value}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    record = await sources.get(record_id)
    if record["kind"] == "immune.detection":
        request = Detect.model_validate(record["payload"]["request"])
        value = await detect_value(sources, request)
        if canonical(value) != canonical(record["payload"]):
            raise ValueError("Stored anomaly detection differs from calibrated replay")
        # detect_value has validated the live profile and replayed its fit. These
        # are the same bounded Reader snapshots, not unchecked replacement data.
        profile = (await sources.get(request.profile_id, "immune.profile"))["payload"]
        activation = Activate.model_validate(profile["request"])
        fit = (await sources.get(activation.fit_id, "immune.fit"))["payload"]
        profile_id = str(request.profile_id)
        result = {**value["result"], "assumptions": value["calibration_assumptions"]}
        citations = [binding["citation"] for binding in value["source_bindings"]]
    elif record["kind"] in ("immune.fit", "immune.profile"):
        if record["kind"] == "immune.fit":
            value = fit = await load_fit(sources, UUID(str(record_id)))
            profile, profile_id = None, None
        else:
            value, fit = await load_profile(sources, UUID(str(record_id)))
            profile, profile_id = value, str(record_id)
        result = {"calibration": fit["result"]["calibration"], "validation": fit["result"]["validation"],
            "prototype_count": len(fit["result"]["model"]["prototypes"]),
            "detector_count": len(fit["result"]["model"]["detectors"]), "assumptions": fit["request"]["assumptions"],
            "active_advisory_profile": record["kind"] == "immune.profile"}
        citations = sorted({binding["citation"] for split in fit["source_bindings"].values() for binding in split})
    else:
        raise ValueError("A checked anomaly fit, advisory profile or detection is required")
    await sources.revalidate()
    return {"record_id": str(record_id), "kind": record["kind"], "result": result, "citations": citations,
        "parameters": {"features": fit["request"]["features"],
            "normalization": "(value - lower) / (upper - lower); out-of-range inference remains explicitly flagged",
            "group_score": "maximum observation score in each declared group",
            "detector_radius": fit["request"]["detector_radius"],
            "detector_weight": fit["request"]["detector_weight"],
            "target_false_positive_rate": fit["request"]["false_positive_target"],
            "maximum_heldout_fpr_upper": fit["request"]["maximum_heldout_fpr_upper"],
            "calibration_group_count": fit["result"]["calibration"]["group_count"]},
        "profile": {"record_id": profile_id, "created_at": profile["created_at"],
            "expires_at": profile["expires_at"], "advisory_only": profile["advisory_only"]} if profile is not None else None,
        "assumptions": fit["request"]["assumptions"],
        "scope": SCOPE, "verification": {"source_bound_fit_and_calibration_replayed": True, "sources_revalidated": True}}
