"""Private, owner-reviewed pairwise utility learning with a held-out gate.

This is a maximum-entropy linear choice model, not a recovered human mind or
inverse RL over unobserved trajectories. It never sends messages or takes action.
"""
from __future__ import annotations

import asyncio
import math
from datetime import datetime, timedelta, timezone
from uuid import UUID

import numpy as np
from pydantic import Field, StrictBool, model_validator

from .documents import Request
from .frontier_common import Sources, sha


class Feature(Request):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{0,39}$")
    description: str = Field(min_length=3, max_length=400)


class Alternative(Request):
    label: str = Field(min_length=1, max_length=100)
    text: str = Field(min_length=1, max_length=8000)
    features: dict[str, float] = Field(min_length=1, max_length=16)

    @model_validator(mode="after")
    def normalized(self):
        if any(not -1 <= x <= 1 for x in self.features.values()):
            raise ValueError("Utility features must be scaled to [-1,1]")
        return self


class Preference(Request):
    domain: str = Field(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")
    decision_group: UUID
    context: str = Field(min_length=1, max_length=6000)
    rubric: list[Feature] = Field(min_length=1, max_length=16)
    chosen: Alternative
    rejected: Alternative
    source_ids: list[UUID] = Field(default_factory=list, max_length=8)
    owner_confirmed: StrictBool

    @model_validator(mode="after")
    def meaningful(self):
        names = [f.name for f in self.rubric]
        if len(set(names)) != len(names) or set(names) != set(self.chosen.features) or set(names) != set(self.rejected.features):
            raise ValueError("All alternatives must use exactly the declared distinct rubric")
        if not self.owner_confirmed or self.chosen.text == self.rejected.text or self.chosen.features == self.rejected.features:
            raise ValueError("Preference needs an explicit, distinguishable owner choice")
        if len(set(self.source_ids)) != len(self.source_ids):
            raise ValueError("Duplicate preference source")
        return self


class Fit(Request):
    training_ids: list[UUID] = Field(min_length=12, max_length=160)
    validation_ids: list[UUID] = Field(min_length=8, max_length=64)
    regularization: float = Field(default=1, ge=.05, le=100)

    @model_validator(mode="after")
    def disjoint(self):
        ids = self.training_ids + self.validation_ids
        if len(ids) != len(set(ids)):
            raise ValueError("Train and validation identifiers must be distinct")
        return self


class Activate(Request):
    fit_id: UUID
    fit_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    owner_approved: StrictBool
    review: str = Field(min_length=10, max_length=2000)
    expires_after_days: int = Field(default=30, ge=1, le=90)


class Rank(Request):
    profile_id: UUID
    alternatives: list[Alternative] = Field(min_length=2, max_length=20)


OPERATIONS = {"twin.preference": Preference, "twin.fit": Fit,
              "twin.activate": Activate, "twin.rank": Rank}
CONSENTS = {name: "memory" for name in OPERATIONS}
CONDITIONAL_CONSENTS = {"twin.fit": {"training": ["training_ids", "validation_ids"]}}


def required_consents(operation, payload):
    return ["training"] if operation == "twin.fit" else []


def sigmoid(values):
    values = np.asarray(values, dtype=float)
    return np.exp(-np.logaddexp(0, -values))


def fit_choice(train, validation, regularization):
    """Newton updates on strictly convex L2 logistic loss; oriented chosen deltas."""
    x, holdout = np.asarray(train, dtype=float), np.asarray(validation, dtype=float)
    if x.ndim != 2 or holdout.ndim != 2 or x.shape[1] != holdout.shape[1] or not 1 <= x.shape[1] <= 16:
        raise ValueError("Invalid preference matrices")
    if not np.isfinite(x).all() or not np.isfinite(holdout).all() or np.abs(x).max() > 2 or np.abs(holdout).max() > 2:
        raise ValueError("Invalid preference feature values")
    if len(x) < 12 or len(holdout) < 8 or not .05 <= regularization <= 100:
        raise ValueError("Insufficient independent decisions or invalid regularization")
    w = np.zeros(x.shape[1])
    def objective(v):
        return float(np.logaddexp(0, -(x @ v)).sum() + .5 * regularization * (v @ v))
    converged = False
    for iteration in range(80):
        p = sigmoid(x @ w)
        gradient = x.T @ (p - 1) + regularization * w
        hessian = x.T @ (x * (p * (1-p))[:, None]) + regularization * np.eye(x.shape[1])
        if np.linalg.norm(gradient, ord=np.inf) < 1e-8:
            converged = True
            break
        step = np.linalg.solve(hessian, gradient)
        rate, before = 1., objective(w)
        for _ in range(32):
            next_w = w - rate * step
            if objective(next_w) <= before - 1e-4 * rate * float(gradient @ step):
                w = next_w
                break
            rate *= .5
        else:
            raise ValueError("Utility optimization failed its descent bound")
    if not converged:
        raise ValueError("Utility optimization did not converge")
    margins = holdout @ w
    probabilities = sigmoid(margins)
    correct = int(np.count_nonzero(margins > 1e-10))
    ties = int(np.count_nonzero(np.abs(margins) <= 1e-10))
    accuracy = (correct + .5*ties) / len(holdout)
    loss = float(np.logaddexp(0, -margins).mean())
    # Gate is deliberately fixed: no tuning on this holdout inside the operation.
    gate = accuracy >= .625 and loss < math.log(2) - .01
    return {"weights": [float(v) for v in w], "converged": True, "iterations": iteration+1,
            "regularization": regularization, "training_decisions": len(x),
            "validation": {"decisions": len(holdout), "choice_accuracy": accuracy,
                "ties": ties, "mean_log_loss": loss, "brier_score": float(((1-probabilities)**2).mean()),
                "uniform_baseline_log_loss": math.log(2), "uniform_baseline_accuracy": .5,
                "gate_passed": gate, "gate": {"minimum_accuracy": .625, "maximum_log_loss": math.log(2)-.01},
                "independent_external_evaluation": False}}


def split_preferences(training: list[dict], validation: list[dict]):
    all_rows = training + validation
    rubric = all_rows[0]["rubric"]
    domain = all_rows[0]["domain"]
    if any(row["rubric"] != rubric or row["domain"] != domain for row in all_rows):
        raise ValueError("Preference rubrics and domains must match exactly")
    # One decision per group, no repeated context/pair, and no shared source
    # across partitions. Owner grouping is recorded as an assertion, not inferred.
    groups, pairs = set(), set()
    for row in all_rows:
        pair = sha([row["context"], sorted([row["chosen"]["text"], row["rejected"]["text"]])])
        if row["decision_group"] in groups or pair in pairs:
            raise ValueError("Repeated decisions would contaminate the evaluation")
        groups.add(row["decision_group"])
        pairs.add(pair)
    train_sources = {source for row in training for source in row["source_ids"]}
    validation_sources = {source for row in validation for source in row["source_ids"]}
    if train_sources & validation_sources:
        raise ValueError("Training and validation must be source-disjoint")
    names = [feature["name"] for feature in rubric]
    def matrix(rows):
        return [[r["chosen"]["features"][name] - r["rejected"]["features"][name] for name in names] for r in rows]
    return matrix(training), matrix(validation), rubric, domain


async def active_profile(ctx, profile_id, sources=None):
    await ctx.require_consent("memory")
    sources = sources or Sources(ctx)
    record = await sources.get(profile_id, "twin.profile")
    profile = record["payload"]
    deadline=datetime.fromisoformat(profile["expires_at"])
    if deadline <= datetime.now(timezone.utc):
        raise ValueError("Utility profile has expired")
    ctx.require_valid_until(deadline)
    fitted = await sources.get(profile["fit_id"], "twin.fit")
    if sha(fitted["payload"]) != profile["fit_sha256"] or not fitted["payload"]["fit"]["validation"]["gate_passed"]:
        raise ValueError("Utility profile no longer matches its approved fit")
    if deadline <= datetime.now(timezone.utc):
        raise ValueError("Utility profile expired during its source read")
    return profile, fitted["payload"]


async def profile_context(ctx, profile_id):
    """Only user-approved guidance enters synthesis; it never outranks task facts."""
    sources = Sources(ctx)
    profile, fitted = await active_profile(ctx, profile_id, sources)
    weights = fitted["fit"]["weights"]
    guidance = [{**feature, "relative_utility_weight": weights[i]}
                for i, feature in enumerate(fitted["rubric"])]
    await sources.revalidate()
    if datetime.fromisoformat(profile['expires_at']) <= datetime.now(timezone.utc):
        raise ValueError('Utility profile expired during evidence revalidation')
    return {"profile_id": str(profile_id), "domain": fitted["domain"], "expires_at": profile["expires_at"],
            "preferences": guidance, "authority": "owner_approved_style_and_choice_preferences",
            "scope": "Apply only when relevant to the current task; do not invent facts or act on the owner's behalf.",
            "factual_truth_verified": False}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown twin operation")
    request = OPERATIONS[operation].model_validate(payload)
    await ctx.require_consent("memory")
    sources, parents = Sources(ctx), []
    if isinstance(request, Preference):
        for identifier in request.source_ids:
            await sources.reader.describe(identifier)
        result = request.model_dump(mode="json")
        result.update({"version": "owner-pairwise-choice-v1", "implicit_telemetry_used": False})
        parents, kind = request.source_ids, "twin.preference"
    elif isinstance(request, Fit):
        await ctx.require_consent("training")
        training = [(await sources.get(r, "twin.preference"))["payload"] for r in request.training_ids]
        validation = [(await sources.get(r, "twin.preference"))["payload"] for r in request.validation_ids]
        train, heldout, rubric, domain = split_preferences(training, validation)
        fit = await asyncio.to_thread(fit_choice, train, heldout, request.regularization)
        result = {"version": "private-linear-choice-v1", "domain": domain, "rubric": rubric, "fit": fit,
                  "training_ids": [str(x) for x in request.training_ids], "validation_ids": [str(x) for x in request.validation_ids],
                  "method": "L2 maximum-entropy pairwise logistic choice model",
                  "limitations": ["Declared features and independent decision groups are owner-supplied.",
                      "This holdout is a reuseable user-owned sample, not a hidden certification set; repeated tuning can overfit it.",
                      "Choice scores measure relative preference, not expertise, factual correctness or a recovered human utility function.",
                      "No LoRA adapter, action policy or automatic delegation is created."]}
        parents, kind = request.training_ids + request.validation_ids, "twin.fit"
    elif isinstance(request, Activate):
        fitted = await sources.get(request.fit_id, "twin.fit")
        if not request.owner_approved or sha(fitted["payload"]) != request.fit_sha256:
            raise ValueError("Owner approval must bind the exact utility fit")
        if not fitted["payload"]["fit"]["validation"]["gate_passed"]:
            raise ValueError("Utility fit failed the held-out preference gate")
        result = {"version": "approved-utility-profile-v1", "fit_id": str(request.fit_id),
                  "fit_sha256": request.fit_sha256, "review": request.review,
                  "owner_approved": True, "expires_at": (datetime.now(timezone.utc)+timedelta(days=request.expires_after_days)).isoformat(),
                  "external_actions_authorized": False}
        parents, kind = [request.fit_id], "twin.profile"
    else:
        profile, fitted = await active_profile(ctx, request.profile_id, sources)
        names = [f["name"] for f in fitted["rubric"]]
        if any(set(x.features) != set(names) for x in request.alternatives) or len({x.label for x in request.alternatives}) != len(request.alternatives):
            raise ValueError("Alternatives need distinct labels and exactly the trained rubric")
        utilities = np.array([sum(x.features[n] * w for n, w in zip(names, fitted["fit"]["weights"])) for x in request.alternatives])
        probabilities = np.exp(utilities-utilities.max())
        probabilities /= probabilities.sum()
        rows = [{"label": x.label, "text": x.text, "relative_utility": float(utilities[i]),
                 "model_choice_share": float(probabilities[i])} for i, x in enumerate(request.alternatives)]
        rows.sort(key=lambda row: (-row["relative_utility"], row["label"]))
        result = {"version": "private-choice-ranking-v1", "profile_id": str(request.profile_id), "alternatives": rows,
                  "model_choice_share_is_truth_probability": False, "external_actions_taken": False}
        parents, kind = [request.profile_id], "twin.ranking"
    await sources.revalidate()
    rid = await ctx.store.create(kind, result, parents=parents)
    return {"record_id": str(rid), "payload_sha256": sha(result), **result}
