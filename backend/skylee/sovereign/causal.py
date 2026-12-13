"""Explicit finite acyclic linear structural causal models.

Graph, coefficients, noise distributions and time interpretation are owner
assumptions. Exact source quotation does not identify a causal mechanism.
Interventions replace equations; unit counterfactuals retain abducted noises.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import math
import random
import statistics
import time
from typing import Literal
from uuid import UUID

from pydantic import Field, StrictBool, StrictInt, model_validator

from ..crypto import canonical, digest
from .formal import CapacityExceeded, IDENTIFIER, StrictModel, checked, rational, render
from .proof_loop import (BoundSource, SHA256, SourceQuote, bind_sources, bounded_record)

MODEL_VERSION = "skylee-linear-scm-v1"
INTERVENTION_VERSION = "skylee-causal-intervention-v1"
COUNTERFACTUAL_VERSION = "skylee-unit-counterfactual-v1"
MAX_VALUE = Fraction(10**12)
MAX_FLOAT_STATE = 1e100


def parameter_number(value: str) -> Fraction:
    result = rational(value)
    if abs(result) > MAX_VALUE:
        raise ValueError("SCM inputs must have absolute value at most 10^12")
    return result


class Basis(StrictModel):
    status: Literal["source_supported_assumption", "owner_assumption"]
    binding_ids: list[str] = Field(default_factory=list, max_length=24)
    justification: str = Field(min_length=12, max_length=2000)

    @model_validator(mode="after")
    def explicit_basis(self):
        if not self.justification.strip() or len(set(self.binding_ids)) != len(self.binding_ids):
            raise ValueError("Assumption justification and unique source IDs are required")
        if (self.status == "source_supported_assumption") != bool(self.binding_ids):
            raise ValueError("Source-supported assumptions require citations; uncited inputs must be owner assumptions")
        return self


class Parameter(StrictModel):
    value: str = Field(max_length=100)
    basis: Basis

    @model_validator(mode="after")
    def number(self):
        parameter_number(self.value)
        return self


class Edge(StrictModel):
    parent: str = Field(pattern=IDENTIFIER)
    coefficient: Parameter

    @model_validator(mode="after")
    def nonzero_edge(self):
        if parameter_number(self.coefficient.value) == 0:
            raise ValueError("Remove a zero-coefficient edge instead of representing it as a causal parent")
        return self


class Noise(StrictModel):
    kind: Literal["constant", "uniform", "discrete"]
    basis: Basis
    constant: str | None = Field(default=None, max_length=100)
    low: str | None = Field(default=None, max_length=100)
    high: str | None = Field(default=None, max_length=100)
    values: list[str] | None = Field(default=None, min_length=1, max_length=32)
    probabilities: list[str] | None = Field(default=None, min_length=1, max_length=32)

    @model_validator(mode="after")
    def distribution(self):
        fields = {"constant", "low", "high", "values", "probabilities"}
        required = {"constant": {"constant"}, "uniform": {"low", "high"},
                    "discrete": {"values", "probabilities"}}[self.kind]
        if {key for key in fields if getattr(self, key) is not None} != required:
            raise ValueError("Noise parameters must exactly match its distribution")
        if self.kind == "constant":
            parameter_number(self.constant)
        elif self.kind == "uniform":
            if parameter_number(self.low) >= parameter_number(self.high):
                raise ValueError("Uniform noise requires low < high")
            if float(parameter_number(self.low)) == float(parameter_number(self.high)):
                raise ValueError("Uniform interval is below the simulation float resolution")
        else:
            values = [parameter_number(value) for value in self.values]
            probabilities = [parameter_number(value) for value in self.probabilities]
            if (len(values) != len(probabilities) or len(set(values)) != len(values)
                    or any(value <= 0 or value > 1 for value in probabilities)
                    or sum(probabilities, Fraction(0)) != 1):
                raise ValueError("Discrete values must be unique with positive probabilities summing exactly to one")
        return self

    def mean(self):
        if self.kind == "constant":
            return parameter_number(self.constant)
        if self.kind == "uniform":
            return checked((parameter_number(self.low) + parameter_number(self.high)) / 2)
        total = Fraction(0)
        for value, probability in zip(self.values, self.probabilities, strict=True):
            total = checked(total + checked(parameter_number(value) * parameter_number(probability)))
        return total

    def supports(self, value: Fraction):
        if self.kind == "constant":
            return value == parameter_number(self.constant)
        if self.kind == "uniform":
            return parameter_number(self.low) <= value <= parameter_number(self.high)
        return value in {parameter_number(item) for item in self.values}


class Node(StrictModel):
    name: str = Field(pattern=IDENTIFIER)
    meaning: str = Field(min_length=1, max_length=1000)
    unit: str = Field(min_length=1, max_length=120)
    time: StrictInt = Field(ge=-1000000, le=1000000)
    intercept: Parameter
    parents: list[Edge] = Field(default_factory=list, max_length=16)
    noise: Noise


class LinearSCM(StrictModel):
    title: str = Field(min_length=1, max_length=240)
    time_axis: str = Field(min_length=1, max_length=400)
    nodes: list[Node] = Field(min_length=1, max_length=24)
    independent_exogenous_noises: StrictBool
    assumptions: list[str] = Field(min_length=1, max_length=24)

    @model_validator(mode="after")
    def graph(self):
        names = {node.name for node in self.nodes}
        if len(names) != len(self.nodes) or sum(len(node.parents) for node in self.nodes) > 96:
            raise ValueError("SCM requires unique nodes and at most 96 edges")
        if not self.independent_exogenous_noises:
            raise ValueError("This SCM requires independent exogenous noises; represent shared causes explicitly")
        if any(not item.strip() or len(item) > 2000 for item in self.assumptions):
            raise ValueError("Model assumptions must be nonblank and bounded")
        lookup = {node.name: node for node in self.nodes}
        for node in self.nodes:
            parents = [edge.parent for edge in node.parents]
            if len(set(parents)) != len(parents) or not set(parents) <= names or node.name in parents:
                raise ValueError("Causal parents must be declared, unique, and distinct from their child")
            if any(lookup[parent].time > node.time for parent in parents):
                raise ValueError("A causal parent cannot have a later time label than its child")
        topological_order(self)
        return self


def topological_order(model: LinearSCM) -> list[str]:
    unresolved = {node.name: {edge.parent for edge in node.parents} for node in model.nodes}
    result = []
    while unresolved:
        ready = sorted(key for key, parents in unresolved.items() if not parents)
        if not ready:
            raise ValueError("SCM must be acyclic; time-unroll a feedback system into separate nodes")
        result.extend(ready)
        for name in ready:
            del unresolved[name]
        for parents in unresolved.values():
            parents.difference_update(ready)
    return result


def parameter_bases(model):
    for node in model.nodes:
        yield f"{node.name}.intercept", node.intercept.basis
        yield f"{node.name}.noise", node.noise.basis
        for edge in node.parents:
            yield f"{edge.parent}->{node.name}.coefficient", edge.coefficient.basis


def validate_source_bases(model, sources):
    names = {source.binding_id for source in sources}
    for label, basis in parameter_bases(model):
        if not set(basis.binding_ids) <= names:
            raise ValueError(f"Unknown source binding for {label}")


class DefineRequest(StrictModel):
    model: LinearSCM
    sources: list[SourceQuote] = Field(default_factory=list, max_length=24)
    owner_approved: StrictBool
    review_note: str = Field(min_length=12, max_length=4000)

    @model_validator(mode="after")
    def approval(self):
        if not self.owner_approved or not self.review_note.strip():
            raise ValueError("Owner approval of the structural assumptions is required")
        validate_source_bases(self.model, self.sources)
        return self


class InterventionRequest(StrictModel):
    model_id: UUID
    model_sha256: str = Field(pattern=SHA256)
    intervention: dict[str, str] = Field(min_length=1, max_length=24)
    reference: dict[str, str] = Field(default_factory=dict, max_length=24)
    outcomes: list[str] = Field(min_length=1, max_length=16)
    samples: StrictInt = Field(default=2000, ge=100, le=10000)
    seed: StrictInt = Field(ge=0, le=2**63 - 1)

    @model_validator(mode="after")
    def numbers(self):
        if len(set(self.outcomes)) != len(self.outcomes):
            raise ValueError("Outcomes must be unique")
        for value in [*self.intervention.values(), *self.reference.values()]:
            parameter_number(value)
        return self


class CounterfactualRequest(StrictModel):
    model_id: UUID
    model_sha256: str = Field(pattern=SHA256)
    observations: dict[str, str] = Field(min_length=1, max_length=24)
    intervention: dict[str, str] = Field(min_length=1, max_length=24)
    observation_description: str = Field(min_length=12, max_length=2000)

    @model_validator(mode="after")
    def numbers(self):
        for value in [*self.observations.values(), *self.intervention.values()]:
            parameter_number(value)
        return self


OPERATIONS = {"causal.define": DefineRequest, "causal.intervene": InterventionRequest,
              "causal.counterfactual": CounterfactualRequest}
CONSENTS = {operation: "simulation" for operation in OPERATIONS}

SCOPE = {"model_class": "finite acyclic additive linear SCM with independent exogenous noises",
         "causal_identification_from_observations": False, "source_quotes_establish_causality": False,
         "unit_labels_dimensionally_verified": False, "forecast_calibration_established": False,
         "interpretation": "Conditional consequences of explicitly supplied structural assumptions"}


def _validate_action(model, interventions, outcomes=None):
    names = {node.name for node in model.nodes}
    if not set(interventions) <= names or outcomes is not None and not set(outcomes) <= names:
        raise ValueError("Intervention or outcome names are absent from the SCM")
    for value in interventions.values():
        parameter_number(value)


def exact_world(model, noises: dict[str, Fraction], interventions: dict[str, str]) -> dict[str, Fraction]:
    _validate_action(model, interventions)
    lookup = {node.name: node for node in model.nodes}
    if set(noises) != set(lookup):
        raise ValueError("Every node requires an exogenous noise value")
    values = {}
    for name in topological_order(model):
        if name in interventions:
            values[name] = parameter_number(interventions[name])
            continue
        node = lookup[name]
        value = checked(parameter_number(node.intercept.value) + noises[name])
        for edge in node.parents:
            value = checked(value + checked(parameter_number(edge.coefficient.value) * values[edge.parent]))
        values[name] = value
    return values


def source_support(model):
    return [{"parameter": label, "basis": basis.model_dump(mode="json"),
             "causal_identification_verified": False} for label, basis in parameter_bases(model)]


def action_edges(model, interventions):
    return [{"parent": edge.parent, "child": node.name}
            for node in model.nodes if node.name in interventions for edge in node.parents]


def _finite(value):
    if not math.isfinite(value) or abs(value) > MAX_FLOAT_STATE:
        raise CapacityExceeded("SCM numerical magnitude exceeds its finite-state limit")
    return value


def _float_mechanisms(model):
    lookup = {node.name: node for node in model.nodes}
    result = []
    for name in topological_order(model):
        node = lookup[name]
        noise = node.noise
        if noise.kind == "constant":
            parameters = (float(parameter_number(noise.constant)),)
        elif noise.kind == "uniform":
            parameters = (float(parameter_number(noise.low)), float(parameter_number(noise.high)))
        else:
            parameters = ([float(parameter_number(value)) for value in noise.values],
                          [float(parameter_number(value)) for value in noise.probabilities])
        result.append((name, float(parameter_number(node.intercept.value)),
                       [(edge.parent, float(parameter_number(edge.coefficient.value))) for edge in node.parents],
                       noise.kind, parameters))
    return result


def _float_world(mechanisms, noises, intervention):
    values = {}
    for name, intercept, parents, _, _ in mechanisms:
        if name in intervention:
            values[name] = intervention[name]
        else:
            values[name] = _finite(math.fsum([intercept, noises[name],
                *[_finite(coefficient * values[parent]) for parent, coefficient in parents]]))
    return values


def _summary(values):
    mean = _finite(statistics.fmean(values))
    variance = statistics.variance(values, xbar=mean) if len(values) > 1 else 0.0
    if not math.isfinite(variance):
        raise CapacityExceeded("SCM variance exceeds finite arithmetic bounds")
    error = math.sqrt(variance / len(values))
    ordered = sorted(values)

    def percentile(probability):
        index = (len(ordered) - 1) * probability
        lo, hi = math.floor(index), math.ceil(index)
        return _finite(ordered[lo] + (ordered[hi] - ordered[lo]) * (index - lo))

    return {"mean": mean, "sample_standard_deviation": math.sqrt(variance), "monte_carlo_standard_error": error,
            "approximate_95pct_mc_mean_interval": [_finite(mean - 1.96 * error), _finite(mean + 1.96 * error)],
            "sample_quantiles": {"p05": percentile(.05), "p50": percentile(.5), "p95": percentile(.95)}}


def paired_intervention(model: LinearSCM, request: InterventionRequest) -> dict:
    """Same exogenous draws in both worlds; no observational filtering occurs."""
    _validate_action(model, request.intervention, request.outcomes)
    _validate_action(model, request.reference)
    steps = request.samples * (2 * len(model.nodes) + 2 * sum(len(n.parents) for n in model.nodes) + 3 * len(request.outcomes))
    if steps > 1000000:
        raise CapacityExceeded("Paired simulation exceeds one million bounded arithmetic/sample steps")
    mechanisms = _float_mechanisms(model)
    intervention = {key: float(parameter_number(value)) for key, value in request.intervention.items()}
    reference = {key: float(parameter_number(value)) for key, value in request.reference.items()}
    rng, trace, preview = random.Random(request.seed), hashlib.sha256(), []
    samples = {name: {"reference": [], "intervention": [], "paired_effect": []} for name in request.outcomes}
    deadline = time.monotonic() + 10
    for index in range(request.samples):
        if index % 128 == 0 and time.monotonic() > deadline:
            raise CapacityExceeded("Paired simulation time limit exceeded")
        noises = {}
        for name, _, _, kind, parameters in mechanisms:
            if kind == "constant":
                noise = parameters[0]
            elif kind == "uniform":
                noise = rng.uniform(*parameters)
            else:
                noise = rng.choices(parameters[0], weights=parameters[1], k=1)[0]
            noises[name] = _finite(noise)
        trace.update(canonical(noises))
        before = _float_world(mechanisms, noises, reference)
        after = _float_world(mechanisms, noises, intervention)
        for name in request.outcomes:
            samples[name]["reference"].append(before[name])
            samples[name]["intervention"].append(after[name])
            samples[name]["paired_effect"].append(_finite(after[name] - before[name]))
        if index < 5:
            preview.append({"reference": {name: before[name] for name in request.outcomes},
                            "intervention": {name: after[name] for name in request.outcomes}})
    means = {node.name: node.noise.mean() for node in model.nodes}
    exact_reference, exact_intervention = exact_world(model, means, request.reference), exact_world(model, means, request.intervention)
    return {"version": INTERVENTION_VERSION, "method": "atomic_do_replacement_with_common_random_numbers",
            "samples": request.samples, "seed": request.seed, "noise_trace_sha256": trace.hexdigest(),
            "rng": "Python random.Random MT19937; float Monte Carlo, exact rational analytic means",
            "intervention": request.intervention, "reference": request.reference,
            "removed_incoming_edges": {"intervention": action_edges(model, request.intervention),
                                       "reference": action_edges(model, request.reference)},
            "summaries": {name: {kind: _summary(values) for kind, values in groups.items()} for name, groups in samples.items()},
            "exact_model_expectations": {name: {"reference": render(exact_reference[name]),
                "intervention": render(exact_intervention[name]),
                "effect": render(checked(exact_intervention[name] - exact_reference[name]))} for name in request.outcomes},
            "paired_preview": preview, "scope": SCOPE,
            "uncertainty": "Intervals are approximate Monte Carlo error of the mean conditional on this SCM; they exclude parameter, identification and real-world forecast uncertainty"}


def unit_counterfactual(model: LinearSCM, request: CounterfactualRequest) -> dict:
    """Abduction → action → prediction for an observed, complete additive SCM."""
    _validate_action(model, request.intervention)
    names = {node.name for node in model.nodes}
    if set(request.observations) != names:
        raise ValueError("Unit counterfactuals require one observation for every modeled node; partial observations do not identify all noises")
    observations = {name: parameter_number(value) for name, value in request.observations.items()}
    noises = {}
    for node in model.nodes:
        expected = parameter_number(node.intercept.value)
        for edge in node.parents:
            expected = checked(expected + checked(parameter_number(edge.coefficient.value) * observations[edge.parent]))
        noises[node.name] = checked(observations[node.name] - expected)
        if not node.noise.supports(noises[node.name]):
            raise ValueError(f"Observation implies noise outside the declared support for {node.name}")
    reconstructed = exact_world(model, noises, {})
    if reconstructed != observations:
        raise ArithmeticError("Abducted noises do not exactly reconstruct the observed unit")
    counterfactual = exact_world(model, noises, request.intervention)
    return {"version": COUNTERFACTUAL_VERSION, "method": "exact_additive_noise_abduction_action_prediction",
            "abduction": {"observations": {k: render(v) for k, v in observations.items()},
                          "noise_values": {k: render(v) for k, v in noises.items()},
                          "full_observation_required": True, "within_declared_noise_support": True,
                          "observation_description": request.observation_description},
            "action": {"do": request.intervention, "removed_incoming_edges": action_edges(model, request.intervention)},
            "prediction": {"baseline_reconstructed": {k: render(v) for k, v in reconstructed.items()},
                           "counterfactual": {k: render(v) for k, v in counterfactual.items()},
                           "effects": {k: render(checked(counterfactual[k] - observations[k])) for k in sorted(names)}},
            "arithmetic": "exact rational", "noise_values_reused": True, "scope": SCOPE,
            "uncertainty": "A conditional model counterfactual, not an empirically identified or calibrated prediction"}


async def _load_model(ctx, request):
    record, _ = await bounded_record(ctx, request.model_id, "causal.model")
    value = record["payload"]
    if value.get("version") != MODEL_VERSION or value.get("scope") != SCOPE:
        raise ValueError("Unsupported structural-model version or scope")
    model = LinearSCM.model_validate(value["model"])
    fingerprint = digest(canonical(model.model_dump(mode="json")))
    if fingerprint != value["model_sha256"] or fingerprint != request.model_sha256:
        raise ValueError("Structural model digest does not match the requested model")
    sources = [BoundSource.model_validate(source) for source in value["source_bindings"]]
    validate_source_bases(model, sources)
    approval = value["owner_review"]
    if (approval.get("owner_approved") is not True or approval.get("owner_id") != str(ctx.owner)
            or approval.get("model_sha256") != fingerprint):
        raise ValueError("Structural model lacks bound owner approval")
    await bind_sources(ctx, sources)
    return model, sources


def result_payload(model, sources, request, result):
    return {**result, "request": request.model_dump(mode="json"),
            "model_id": str(request.model_id), "model_sha256": request.model_sha256,
            "source_bindings": [source.model_dump(mode="json") for source in sources],
            "source_support": source_support(model), "assumptions": model.assumptions,
            "time_axis": model.time_axis, "node_time_labels": {node.name: node.time for node in model.nodes}}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown causal operation")
    await ctx.require_consent("simulation")
    request = OPERATIONS[operation].model_validate(payload)
    if operation == "causal.define":
        sources = await bind_sources(ctx, request.sources)
        model = request.model.model_dump(mode="json")
        fingerprint = digest(canonical(model))
        result = {"version": MODEL_VERSION, "model": model, "model_sha256": fingerprint,
                  "source_bindings": [source.model_dump(mode="json") for source in sources],
                  "owner_review": {"owner_id": str(ctx.owner), "owner_approved": True, "model_sha256": fingerprint,
                                   "review_note": request.review_note, "approved_at": datetime.now(timezone.utc).isoformat()},
                  "topological_order": topological_order(request.model), "source_support": source_support(request.model), "scope": SCOPE}
        rid = await ctx.store.create("causal.model", result, parents=list(dict.fromkeys(source.source_id for source in sources)),
                                     metadata={"version": MODEL_VERSION, "nodes": len(request.model.nodes)})
        return {"record_id": str(rid), **result}
    model, sources = await _load_model(ctx, request)
    function = paired_intervention if operation == "causal.intervene" else unit_counterfactual
    result = await asyncio.to_thread(function, model, request)
    await bind_sources(ctx, sources)
    result = result_payload(model, sources, request, result)
    parents = [request.model_id, *dict.fromkeys(source.source_id for source in sources)]
    kind = "causal.intervention" if operation == "causal.intervene" else "causal.counterfactual"
    rid = await ctx.store.create(kind, result, parents=parents, metadata={"version": result["version"]})
    return {"record_id": str(rid), **result}


async def analysis_context(ctx, record_id):
    """Replay a source-bound stored request before exposing a causal result."""
    await ctx.require_consent("simulation")
    identifier = UUID(str(record_id))
    descriptor = await ctx.store.describe(identifier)
    kind = descriptor["kind"]
    if kind not in {"causal.intervention", "causal.counterfactual"}:
        raise ValueError("An executed causal result is required")
    record, _ = await bounded_record(ctx, identifier, kind)
    value = record["payload"]
    request_type = InterventionRequest if kind == "causal.intervention" else CounterfactualRequest
    request = request_type.model_validate(value["request"])
    model, sources = await _load_model(ctx, request)
    function = paired_intervention if kind == "causal.intervention" else unit_counterfactual
    computed = await asyncio.to_thread(function, model, request)
    if canonical(result_payload(model, sources, request, computed)) != canonical(value):
        raise ValueError("Stored causal result differs from deterministic request replay")
    await bind_sources(ctx, sources)
    compact = {key: item for key, item in computed.items() if key not in {"paired_preview"}}
    return {"version": value["version"], "kind": kind, "record_id": str(identifier),
            "model_id": str(request.model_id), "model_sha256": request.model_sha256,
            "result_sha256": digest(canonical(value)), "request": request.model_dump(mode="json"),
            "model": model.model_dump(mode="json"), "result": compact,
            "source_bindings": [source.model_dump(mode="json") for source in sources],
            "verification": {"deterministic_replay_matches": True, "source_bindings_revalidated": True,
                             "causal_identification_verified": False}, "scope": SCOPE}
