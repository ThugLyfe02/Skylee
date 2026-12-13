"""Bounded symbolic-regression search with withheld evaluation and falsification.

The search operates on the existing total arithmetic DSL. It never runs Python
from a document. A formula matching measurements remains a conjecture, not a
theorem, a causal mechanism, a patentability opinion, or a scientific discovery.
"""
from __future__ import annotations

import asyncio
import math
from typing import Literal
from uuid import UUID

from pydantic import Field, StrictBool, StrictInt, model_validator

from . import numeric_dsl
from .documents import Request, canonical
from .frontier_common import Quote, Sources, save_replay_record, sha
from .survival import strict_json

VERSION = "finite-arithmetic-conjectures-v1"
SCOPE = "Search and falsification within a disclosed finite arithmetic grammar and supplied measurements; finite agreement does not prove a universal law or scientific novelty."
KEY = r"^[A-Za-z][A-Za-z0-9_]{0,31}$"


class Variable(Request):
    name: str = Field(pattern=KEY)
    unit: str = Field(min_length=1, max_length=80)
    lower: float = Field(ge=-1e6, le=1e6)
    upper: float = Field(ge=-1e6, le=1e6)

    @model_validator(mode="after")
    def bounded(self):
        if self.lower >= self.upper or self.name in {"target", "min", "max", "abs"}:
            raise ValueError("Distinct domain bounds and non-reserved variable names are required")
        return self


class Observation(Request):
    sample_id: str = Field(pattern=KEY)
    group_id: str = Field(pattern=KEY)
    evidence: Quote


class Search(Request):
    variables: list[Variable] = Field(min_length=1, max_length=4)
    target_unit: str = Field(min_length=1, max_length=80)
    training: list[Observation] = Field(min_length=4, max_length=48)
    heldout: list[Observation] = Field(min_length=2, max_length=24)
    constants: list[float] = Field(default_factory=lambda: [0.0, 1.0, 2.0], max_length=8)
    operators: list[Literal["add", "sub", "mul", "div", "abs"]] = Field(default_factory=lambda: ["add", "sub", "mul"], min_length=1, max_length=5)
    rounds: StrictInt = Field(default=3, ge=1, le=4)
    beam_width: StrictInt = Field(default=12, ge=2, le=24)
    max_candidates: StrictInt = Field(default=512, ge=16, le=2048)
    complexity_penalty: float = Field(default=.000001, ge=0, le=1)
    absolute_tolerance: float = Field(default=.000001, gt=0, le=1e6)
    relative_tolerance: float = Field(default=.000001, ge=0, le=1)
    assumptions: str = Field(min_length=20, max_length=3000)
    owner_approved: StrictBool

    @model_validator(mode="after")
    def separated(self):
        if not self.owner_approved or len({v.name for v in self.variables}) != len(self.variables):
            raise ValueError("Approved model and distinct variables are required")
        if len(set(self.constants)) != len(self.constants) or any(abs(c) > 1e6 for c in self.constants) or len(set(self.operators)) != len(self.operators):
            raise ValueError("Constants and operators must be distinct and bounded")
        observations = self.training+self.heldout
        if len({o.sample_id for o in observations}) != len(observations):
            raise ValueError("Observation identifiers must be distinct")
        if {o.group_id for o in self.training} & {o.group_id for o in self.heldout}:
            raise ValueError("Training and heldout groups must be disjoint")
        if len({(o.evidence.source_id, o.evidence.pointer, o.evidence.start, o.evidence.text) for o in observations}) != len(observations):
            raise ValueError("A source observation cannot be reused across evaluation slots")
        if sum(len(o.evidence.text.encode()) for o in observations) > 32000:
            raise ValueError("Conjecture source budget exceeded")
        return self


class Check(Request):
    candidate_id: UUID
    observations: list[Observation] = Field(min_length=1, max_length=48)

    @model_validator(mode="after")
    def distinct(self):
        if len({o.sample_id for o in self.observations}) != len(self.observations) or sum(len(o.evidence.text.encode()) for o in self.observations) > 16000:
            raise ValueError("Falsification observations must be distinct and bounded")
        return self


OPERATIONS = {"conjecture.search": Search, "conjecture.check": Check}
CONSENTS = {operation: "simulation" for operation in OPERATIONS}


def observations(items, variables):
    result = []
    names = {v.name for v in variables}
    for item in items:
        row = strict_json(item.evidence.text)
        if not isinstance(row, dict) or set(row) != names | {"target"} or any(type(x) not in (int, float) or not math.isfinite(x) or abs(x) > 1e9 for x in row.values()):
            raise ValueError("Every source observation must be JSON with exactly the declared numeric variables and target")
        if any(not v.lower <= row[v.name] <= v.upper for v in variables):
            raise ValueError("Observation is outside the declared input domain")
        result.append({"sample_id": item.sample_id, "group_id": item.group_id,
            "inputs": {name: float(row[name]) for name in sorted(names)}, "target": float(row["target"])})
    return result


def _size(tree):
    return 1+sum(_size(child) for child in tree.get("args", []))


def _evaluate(tree, rows, absolute, relative):
    residuals, counterexamples = [], []
    for row in rows:
        value = numeric_dsl.evaluate(tree, row["inputs"])
        error = value-row["target"]
        residuals.append(error)
        if abs(error) > absolute+relative*abs(row["target"]):
            counterexamples.append({"sample_id": row["sample_id"], "inputs": row["inputs"], "expected": row["target"],
                "predicted": value, "absolute_error": abs(error)})
    return {"sample_count": len(rows), "mse": sum(x*x for x in residuals)/len(rows),
        "maximum_absolute_error": max(abs(x) for x in residuals), "within_declared_tolerance": not counterexamples,
        "counterexample_count": len(counterexamples), "counterexamples": counterexamples[:8]}


def search(request: Search) -> dict:
    training, heldout = observations(request.training, request.variables), observations(request.heldout, request.variables)
    coordinates = [canonical(row["inputs"]) for row in training+heldout]
    if len(set(coordinates)) != len(coordinates):
        raise ValueError("Duplicate input coordinates would contaminate search and evaluation")
    names = {v.name for v in request.variables}
    bounds = {v.name: (v.lower, v.upper) for v in request.variables}
    target_scale = max(1.0, sum(row["target"]**2 for row in training)/len(training))
    attempted, invalid, seen, pool = 0, 0, set(), []

    def offer(expression):
        nonlocal attempted, invalid
        if expression in seen or attempted >= request.max_candidates:
            return
        seen.add(expression)
        attempted += 1
        try:
            tree = numeric_dsl.compile_expression(expression, names)
            size = _size(tree)
            if size > 31:
                raise ValueError("Candidate AST exceeds 31 nodes")
            numeric_dsl.interval(tree, bounds)
            metrics = _evaluate(tree, training, request.absolute_tolerance, request.relative_tolerance)
            score = metrics["mse"]/target_scale+request.complexity_penalty*size
        except ValueError:
            invalid += 1
            return
        pool.append({"expression": expression, "ast": tree, "nodes": size, "training": metrics, "score": score})

    atoms = sorted(names)+[repr(float(x)) for x in request.constants]
    for expression in atoms:
        offer(expression)
    rank = lambda value: (value["score"], value["training"]["mse"], value["nodes"], value["expression"])
    symbol = {"add": "+", "sub": "-", "mul": "*", "div": "/"}
    completed_rounds = 0
    for _ in range(request.rounds):
        current = sorted(pool, key=rank)[:request.beam_width]
        if not current or attempted >= request.max_candidates:
            break
        # All selection uses only training residuals; heldout targets enter no
        # ranking, pruning, grammar expansion or stopping decision.
        partners = sorted(set(atoms+[c["expression"] for c in current]))
        proposed = set()
        for candidate in current:
            left = candidate["expression"]
            for operator in request.operators:
                if operator == "abs":
                    proposed.add(f"abs({left})")
                    continue
                for right in partners:
                    a, b = sorted((left, right)) if operator in {"add", "mul"} else (left, right)
                    proposed.add(f"({a}){symbol[operator]}({b})")
        for expression in sorted(proposed, key=lambda text: (len(text), text)):
            offer(expression)
            if attempted >= request.max_candidates:
                break
        completed_rounds += 1
    if not pool:
        raise ValueError("No total candidate in the declared grammar")
    winner = min(pool, key=rank)
    holdout_report = _evaluate(winner["ast"], heldout, request.absolute_tolerance, request.relative_tolerance)
    return {"expression": winner["expression"], "ast": winner["ast"], "ast_nodes": winner["nodes"],
        "training": winner["training"], "heldout": holdout_report,
        "status": "not_falsified_on_supplied_samples" if winner["training"]["within_declared_tolerance"] and holdout_report["within_declared_tolerance"] else "falsified_on_supplied_samples",
        "candidate_attempts": attempted, "invalid_candidates": invalid, "admitted_candidates": len(pool),
        "completed_rounds": completed_rounds, "budget_exhausted": attempted >= request.max_candidates,
        "selection_objective": "training_mse / max(1, training_target_mean_square) + complexity_penalty * ast_nodes",
        "heldout_used_for_selection": False, "dimensionally_validated": False,
        "universal_validity_or_novelty_proved": False,
        "tolerances": {"absolute": request.absolute_tolerance, "relative": request.relative_tolerance},
        "totality": "Interval-checked on the declared variable box; conservative rejection may exclude valid formulas"}


async def replay(sources, identifier):
    record = await sources.get(identifier, "conjecture.search")
    request = Search.model_validate(record["payload"]["request"])
    bindings = [await sources.quote(o.evidence) for o in request.training+request.heldout]
    value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings,
        "result": await asyncio.to_thread(search, request), "scope": SCOPE}
    if canonical(value) != canonical(record["payload"]):
        raise ValueError("Conjecture differs from training-isolated deterministic replay")
    return value


def check(request: Check, candidate):
    original = Search.model_validate(candidate["request"])
    old = original.training+original.heldout
    if {o.sample_id for o in old} & {o.sample_id for o in request.observations} or {o.group_id for o in old} & {o.group_id for o in request.observations}:
        raise ValueError("New falsification samples and groups must be independent of the original data")
    new_rows = observations(request.observations, original.variables)
    old_coordinates = {canonical(row["inputs"]) for row in observations(old, original.variables)}
    new_coordinates = [canonical(row["inputs"]) for row in new_rows]
    if len(set(new_coordinates)) != len(new_coordinates) or set(new_coordinates) & old_coordinates:
        raise ValueError("Falsification requires distinct, previously unseen input coordinates")
    return {"candidate_payload_sha256": sha(candidate), "expression": candidate["result"]["expression"],
        **_evaluate(candidate["result"]["ast"], new_rows, original.absolute_tolerance, original.relative_tolerance),
        "candidate_modified": False, "universal_validity_proved": False}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown conjecture operation")
    await ctx.require_consent("simulation")
    request = OPERATIONS[operation].model_validate(payload)
    sources = Sources(ctx)
    if isinstance(request, Search):
        items = request.training+request.heldout
        bindings = [await sources.quote(o.evidence) for o in items]
        result = await asyncio.to_thread(search, request)
        kind, parents = "conjecture.search", [o.evidence.source_id for o in items]
    else:
        candidate = await replay(sources, request.candidate_id)
        bindings = candidate["source_bindings"]+[await sources.quote(o.evidence) for o in request.observations]
        result = await asyncio.to_thread(check, request, candidate)
        kind, parents = "conjecture.check", [request.candidate_id]+[o.evidence.source_id for o in request.observations]
    value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings, "result": result, "scope": SCOPE}
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "payload_sha256": sha(value), **value}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("simulation")
    sources = Sources(ctx)
    record = await sources.get(record_id)
    if record["kind"] == "conjecture.search":
        value = await replay(sources, UUID(str(record_id)))
        candidate = value
    elif record["kind"] == "conjecture.check":
        request = Check.model_validate(record["payload"]["request"])
        candidate = await replay(sources, request.candidate_id)
        bindings = candidate["source_bindings"]+[await sources.quote(o.evidence) for o in request.observations]
        value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings,
            "result": await asyncio.to_thread(check, request, candidate), "scope": SCOPE}
        if canonical(value) != canonical(record["payload"]):
            raise ValueError("Falsification report differs from source-bound replay")
    else:
        raise ValueError("Not a conjecture computation")
    await sources.revalidate()
    return {"record_id": str(record_id), "kind": record["kind"], "result": {k: v for k, v in value["result"].items() if k != "ast"},
        "encoding": {key: candidate["request"][key] for key in ("variables", "target_unit", "assumptions", "operators", "rounds", "max_candidates", "complexity_penalty")},
        "source_bindings": value["source_bindings"], "scope": SCOPE,
        "verification": {"deterministic_replay_matches": True, "sources_revalidated": True}}
