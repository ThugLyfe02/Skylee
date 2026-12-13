"""Evidence-bound categorical divergence, with explicit statistical assumptions."""
from __future__ import annotations

from collections import defaultdict

import numpy as np
from pydantic import Field, StrictBool, model_validator

from .documents import Request
from .frontier_common import Quote, Sources, sha


class Outcome(Request):
    name: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    hypothesis: str = Field(min_length=1, max_length=2000)
    baseline_probability: float = Field(ge=0, le=1)


class Observation(Request):
    outcome: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    independent_group: str = Field(min_length=1, max_length=100)
    weight: float = Field(default=1, gt=0, le=1)
    evidence: Quote
    owner_verified: StrictBool


class Compare(Request):
    question: str = Field(min_length=1, max_length=4000)
    outcomes: list[Outcome] = Field(min_length=2, max_length=20)
    baseline_description: str = Field(min_length=10, max_length=2000)
    baseline_evidence: list[Quote] = Field(min_length=1, max_length=8)
    observations: list[Observation] = Field(min_length=3, max_length=96)
    prior_strength: float = Field(default=5, ge=.1, le=1000)
    rare_threshold: float = Field(default=.05, gt=0, le=.5)
    minimum_groups: int = Field(default=3, ge=3, le=96)
    seed: int = Field(default=17, ge=0, le=2**32 - 1)

    @model_validator(mode="after")
    def distributions(self):
        names = [x.name for x in self.outcomes]
        if len(set(names)) != len(names) or abs(sum(x.baseline_probability for x in self.outcomes) - 1) > 1e-9:
            raise ValueError("Baseline must be one normalized distribution over distinct outcomes")
        if any(x.outcome not in names or not x.owner_verified for x in self.observations):
            raise ValueError("Each observation needs an explicit owner-verified outcome")
        if len({x.evidence.source_id for x in self.observations} | {x.source_id for x in self.baseline_evidence}) > 32:
            raise ValueError("Divergence comparison is limited to 32 distinct evidence sources")
        return self


OPERATIONS = {"insight.compare": Compare}
CONSENTS = {}


def divergence(p, q):
    """Natural logarithms. A support conflict is infinity, never silently clipped."""
    p, q = np.asarray(p, dtype=float), np.asarray(q, dtype=float)
    if p.shape != q.shape or p.ndim != 1 or len(p) < 2 or not np.isfinite(p).all() or not np.isfinite(q).all():
        raise ValueError("Invalid probability vectors")
    if (p < 0).any() or (q < 0).any() or abs(p.sum()-1) > 1e-9 or abs(q.sum()-1) > 1e-9:
        raise ValueError("Probability vectors must be normalized")
    def kl(a, b):
        if np.any((a > 0) & (b == 0)):
            return None
        active = a > 0
        return max(0.0, float(np.sum(a[active] * np.log(a[active] / b[active]))))
    m = (p + q) / 2
    result = kl(p, q)
    return {"kl_nats": result, "kl_is_infinite": result is None,
            "jensen_shannon_nats": .5 * (kl(p, m) + kl(q, m)),
            "total_variation": .5 * float(np.abs(p-q).sum())}


def infer(request: Compare):
    labels = [x.name for x in request.outcomes]
    # Duplicated material from one group contributes once. Conflicting observations
    # are not resolved by a model or counted as independent votes.
    groups, source_groups = {}, {}
    for observation in request.observations:
        source = str(observation.evidence.source_id)
        if source in source_groups and source_groups[source] != observation.independent_group:
            raise ValueError("One source cannot manufacture multiple independent groups")
        source_groups[source] = observation.independent_group
        old = groups.get(observation.independent_group)
        if old and old.outcome != observation.outcome:
            raise ValueError("An independent group has contradictory categorical labels")
        if old is None or observation.weight > old.weight:
            groups[observation.independent_group] = observation
    if len(groups) < request.minimum_groups:
        raise ValueError("Insufficient independent evidence groups")
    counts = np.zeros(len(labels))
    support = defaultdict(int)
    for observation in groups.values():
        counts[labels.index(observation.outcome)] += observation.weight
        support[observation.outcome] += 1
    baseline = np.array([x.baseline_probability for x in request.outcomes])
    # A separately disclosed Jeffreys pseudocount supplies support even when the
    # user's baseline asserts zero. KL retains that zero for its comparison.
    alpha = .5 + request.prior_strength * baseline + counts
    posterior = alpha / alpha.sum()
    samples = np.random.default_rng(request.seed).dirichlet(alpha, size=4096)
    intervals = np.quantile(samples, [.05, .95], axis=0)
    rows = []
    for i, outcome in enumerate(request.outcomes):
        gain = float(posterior[i] - baseline[i])
        rows.append({"outcome": outcome.name, "hypothesis": outcome.hypothesis,
                     "baseline_probability": float(baseline[i]), "posterior_mean": float(posterior[i]),
                     "conditional_90_percent_credible_interval": [float(intervals[0, i]), float(intervals[1, i])],
                     "independent_groups": support[outcome.name], "weighted_observations": float(counts[i]),
                     "probability_shift": gain,
                     "contrarian_candidate": bool(baseline[i] <= request.rare_threshold and gain > 0 and support[outcome.name] >= request.minimum_groups)})
    rows.sort(key=lambda r: (-r["probability_shift"], r["outcome"]))
    return {"version": "categorical-evidence-divergence-v1", "question": request.question,
            "method": "weighted Dirichlet categorical update; Jeffreys + declared baseline prior",
            "divergence": divergence(posterior, baseline), "outcomes": rows,
            "groups_counted": len(groups), "duplicate_group_rows_ignored": len(request.observations)-len(groups),
            "prior_strength": request.prior_strength, "jeffreys_per_outcome": .5,
            "posterior_draws": 4096, "seed": request.seed,
            "assumptions": ["Outcome labels are mutually exclusive and exhaustive for the stated question.",
                "Group independence, observation truth and weights are caller assertions, not established by exact-quote checks.",
                "Intervals are conditional on this categorical model and selection process; private uploads are not an unbiased population sample.",
                "Divergence measures disagreement, not truth, investability or predictive alpha."],
            "factual_truth_verified": False, "predictive_calibration_established": False}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown insight operation")
    request = Compare.model_validate(payload)
    sources = Sources(ctx)
    baseline = [await sources.quote(q) for q in request.baseline_evidence]
    observations = [await sources.quote(row.evidence) for row in request.observations]
    result = infer(request)
    result.update({"baseline_description": request.baseline_description,
                   "baseline_evidence": baseline, "observation_evidence": observations,
                   "specification_sha256": sha(request.model_dump(mode="json"))})
    await sources.revalidate()
    parents = {q.source_id for q in request.baseline_evidence} | {q.evidence.source_id for q in request.observations}
    rid = await ctx.store.create("insight.divergence", result, parents=sorted(parents, key=str))
    return {"record_id": str(rid), **result}
