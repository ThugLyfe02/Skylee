"""Owner-reviewed finite transition systems and bounded trace witnesses.

The checked object is a supplied deterministic labeled state graph. It is not
an execution of contracts, extracted prose, legal obligations or arbitrary code.
"""
from __future__ import annotations

import asyncio
from collections import Counter, deque
import random
import re
from typing import Literal
from uuid import UUID

from pydantic import Field, StrictBool, StrictInt, model_validator

from .documents import Request
from .frontier_common import Sources, sha
from .belief_design import (Approval, Budget, IDENT, SHA, approval_payload, bind_approval,
                            parents, read_approved, save_record)

VERSION = "reviewed-finite-transition-system-v1"
SCOPE = {"authority": "bounded_explicit_finite_model_check",
         "natural_language_correspondence_verified": False, "legal_truth_verified": False,
         "arbitrary_program_executed": False, "unbounded_liveness_proven": False}


class State(Request):
    id: str = Field(pattern=IDENT)
    description: str = Field(min_length=1, max_length=400)
    facts: list[str] = Field(default_factory=list, max_length=64)
    terminal: StrictBool = False


class Edge(Request):
    id: str = Field(pattern=IDENT)
    source: str = Field(pattern=IDENT)
    action: str = Field(pattern=IDENT)
    target: str = Field(pattern=IDENT)
    interpretation: str = Field(min_length=8, max_length=400)


class Invariant(Request):
    id: str = Field(pattern=IDENT)
    when_all: list[str] = Field(default_factory=list, max_length=32)
    require_all: list[str] = Field(default_factory=list, max_length=32)
    forbid_any: list[str] = Field(default_factory=list, max_length=32)
    interpretation: str = Field(min_length=8, max_length=400)


class FiniteModel(Request):
    title: str = Field(min_length=1, max_length=200)
    propositions: list[str] = Field(min_length=1, max_length=64)
    states: list[State] = Field(min_length=1, max_length=128)
    initial_states: list[str] = Field(min_length=1, max_length=8)
    transitions: list[Edge] = Field(default_factory=list, max_length=512)
    invariants: list[Invariant] = Field(default_factory=list, max_length=32)

    @model_validator(mode="after")
    def graph(self):
        names, propositions = {s.id for s in self.states}, set(self.propositions)
        if len(names) != len(self.states) or len(propositions) != len(self.propositions):
            raise ValueError("States and propositions must be distinct")
        if any(not re.fullmatch(IDENT, value) for value in self.propositions):
            raise ValueError("Invalid proposition identifier")
        if len(set(self.initial_states)) != len(self.initial_states) or not set(self.initial_states) <= names:
            raise ValueError("Initial states must be distinct declared states")
        if len({edge.id for edge in self.transitions}) != len(self.transitions):
            raise ValueError("Transition identifiers must be distinct")
        if len({(e.source, e.action) for e in self.transitions}) != len(self.transitions):
            raise ValueError("One source/action must have one declared successor")
        terminals = {s.id for s in self.states if s.terminal}
        for state in self.states:
            if len(set(state.facts)) != len(state.facts) or not set(state.facts) <= propositions:
                raise ValueError("State facts must be distinct declared propositions")
        for edge in self.transitions:
            if edge.source not in names or edge.target not in names or edge.source in terminals:
                raise ValueError("Transitions must connect declared states and cannot leave a terminal state")
        if len({r.id for r in self.invariants}) != len(self.invariants):
            raise ValueError("Invariant identifiers must be distinct")
        for rule in self.invariants:
            if not rule.require_all and not rule.forbid_any:
                raise ValueError("Invariant needs at least one required or forbidden fact")
            for values in (rule.when_all, rule.require_all, rule.forbid_any):
                if len(set(values)) != len(values) or not set(values) <= propositions:
                    raise ValueError("Invariant references unknown or duplicate facts")
        return self


class Define(Approval):
    model: FiniteModel


class CheckOptions(Request):
    horizon: StrictInt = Field(default=16, ge=0, le=64)
    mode: Literal["exhaustive", "coverage_guided"] = "exhaustive"
    eventually_any: list[str] = Field(default_factory=list, max_length=32)
    detect_nonterminal_deadlocks: StrictBool = True
    walks: StrictInt = Field(default=100, ge=1, le=2000)
    seed: StrictInt = Field(default=17, ge=0, le=2**63-1)
    max_counterexamples: StrictInt = Field(default=8, ge=1, le=16)


class Check(CheckOptions):
    model_id: UUID
    model_sha256: str = Field(pattern=SHA)


class Differential(Request):
    left_model_id: UUID
    left_sha256: str = Field(pattern=SHA)
    right_model_id: UUID
    right_sha256: str = Field(pattern=SHA)
    left_initial: str = Field(pattern=IDENT)
    right_initial: str = Field(pattern=IDENT)
    observed_propositions: list[str] = Field(min_length=1, max_length=32)
    horizon: StrictInt = Field(default=16, ge=0, le=64)


OPERATIONS = {"transition.define": Define, "transition.check": Check,
              "transition.differential": Differential}
CONSENTS = {name: "simulation" for name in OPERATIONS}


def graph_index(model):
    states = {state.id: state for state in model.states}
    outgoing = {state: [] for state in states}
    for edge in sorted(model.transitions, key=lambda e: e.id):
        outgoing[edge.source].append(edge)
    return states, outgoing


def trace(model, state_ids, edge_ids):
    edges = {e.id: e for e in model.transitions}
    rows = [{"step": 0, "state": state_ids[0], "action": None, "transition": None}]
    for index, (state, edge) in enumerate(zip(state_ids[1:], edge_ids, strict=True), start=1):
        rows.append({"step": index, "state": state, "action": edges[edge].action, "transition": edge})
    return rows


def check_model(model, request):
    if (len(set(request.eventually_any)) != len(request.eventually_any)
            or not set(request.eventually_any) <= set(model.propositions)):
        raise ValueError("Bounded eventuality must reference distinct declared propositions")
    states, outgoing = graph_index(model)
    goal = set(request.eventually_any)
    budget, visits, visited_states = Budget(150_000), Counter(), set()
    issues, witnesses = set(), []
    checked_nodes = 0

    def inspect(state_id, depth, goal_seen, state_path, edge_path):
        nonlocal checked_nodes
        budget.tick()
        checked_nodes += 1
        state = states[state_id]
        visited_states.add(state_id)
        facts = set(state.facts)
        failures = []
        for rule in model.invariants:
            budget.tick()
            if set(rule.when_all) <= facts and (not set(rule.require_all) <= facts or bool(set(rule.forbid_any) & facts)):
                failures.append(("invariant", rule.id, {"missing": sorted(set(rule.require_all)-facts),
                                                      "forbidden": sorted(set(rule.forbid_any)&facts)}))
        if request.detect_nonterminal_deadlocks and not outgoing[state_id] and not state.terminal:
            failures.append(("nonterminal_deadlock", "deadlock", {}))
        if goal and not goal_seen and (depth == request.horizon or not outgoing[state_id]):
            failures.append(("bounded_eventuality", "eventually_any", {"required_any": sorted(goal), "bound": request.horizon}))
        for kind, property_id, detail in failures:
            key = kind, property_id, state_id
            if key not in issues:
                issues.add(key)
                if len(witnesses) < request.max_counterexamples:
                    witnesses.append({"kind": kind, "property": property_id, "state": state_id,
                                      "detail": detail, "trace": trace(model, state_path, edge_path)})

    if request.mode == "exhaustive":
        queue, seen = deque(), set()
        for start in sorted(model.initial_states):
            met = bool(goal & set(states[start].facts))
            queue.append((start, 0, met, [start], []))
            seen.add((start, 0, met))
        while queue:
            state, depth, met, state_path, edge_path = queue.popleft()
            inspect(state, depth, met, state_path, edge_path)
            if depth == request.horizon:
                continue
            for edge in outgoing[state]:
                budget.tick()
                visits[edge.id] += 1
                next_met = met or bool(goal & set(states[edge.target].facts))
                key = edge.target, depth+1, next_met
                if key not in seen:
                    seen.add(key)
                    queue.append((edge.target, depth+1, next_met, [*state_path, edge.target], [*edge_path, edge.id]))
    else:
        if request.walks * (request.horizon+1) * (len(model.invariants)+1) > 150_000:
            raise ValueError("Coverage-guided walk plan exceeds the finite operation budget")
        rng = random.Random(request.seed)
        for index in range(request.walks):
            state = sorted(model.initial_states)[index % len(model.initial_states)]
            met, state_path, edge_path = bool(goal & set(states[state].facts)), [state], []
            for depth in range(request.horizon+1):
                inspect(state, depth, met, state_path, edge_path)
                if depth == request.horizon or not outgoing[state]:
                    break
                # Prefer least visited edges, randomly breaking ties using the supplied seed.
                least = min(visits[edge.id] for edge in outgoing[state])
                edge = rng.choice([edge for edge in outgoing[state] if visits[edge.id] == least])
                visits[edge.id] += 1
                state = edge.target
                met = met or bool(goal & set(states[state].facts))
                state_path.append(state)
                edge_path.append(edge.id)
    complete_edges = all(edge.id in visits for state in visited_states for edge in outgoing[state])
    return {"version": "bounded-transition-check-v1", "mode": request.mode, "horizon": request.horizon,
            "status": "counterexample_found" if issues else "no_violation_in_explored_traces",
            "bounded_exhaustive": request.mode == "exhaustive", "states_visited": sorted(visited_states),
            "edges_visited": sorted(visits), "edge_coverage": {"visited": len(visits), "declared": len(model.transitions)},
            "reachable_safety_complete": request.mode == "exhaustive" and complete_edges,
            "checked_nodes": checked_nodes, "counterexamples": witnesses,
            "distinct_failure_locations": len(issues), "omitted_counterexamples": len(issues)-len(witnesses),
            "seed": request.seed if request.mode == "coverage_guided" else None,
            "coverage_guidance": "least-visited outgoing edge, seeded tie break" if request.mode == "coverage_guided" else None,
            "scope": SCOPE}


def compare_models(left, right, request):
    ls, le = graph_index(left)
    rs, re_ = graph_index(right)
    observed = set(request.observed_propositions)
    if (len(observed) != len(request.observed_propositions) or
            not observed <= set(left.propositions) & set(right.propositions)):
        raise ValueError("Differential observations must be shared, distinct declared propositions")
    if request.left_initial not in left.initial_states or request.right_initial not in right.initial_states:
        raise ValueError("Differential roots must be approved initial states")
    budget = Budget(100_000)
    queue = deque([(request.left_initial, request.right_initial, 0, [])])
    seen, checked, boundary = set(), 0, False
    witness = None
    while queue:
        lstate, rstate, depth, history = queue.popleft()
        if (lstate, rstate) in seen:
            continue
        seen.add((lstate, rstate))
        budget.tick()
        checked += 1
        lp, rp = sorted(observed & set(ls[lstate].facts)), sorted(observed & set(rs[rstate].facts))
        here = {"step": depth, "left_state": lstate, "right_state": rstate,
                "left_observations": lp, "right_observations": rp}
        if lp != rp or ls[lstate].terminal != rs[rstate].terminal:
            witness = {"reason": "state_observation_or_terminal_mismatch", "trace": [*history, here]}
            break
        left_edges, right_edges = {e.action: e for e in le[lstate]}, {e.action: e for e in re_[rstate]}
        if depth == request.horizon:
            boundary = boundary or bool(left_edges or right_edges)
            continue
        for action in sorted(left_edges.keys() | right_edges.keys()):
            budget.tick()
            step = {**here, "action": action,
                    "left_transition": left_edges[action].id if action in left_edges else None,
                    "right_transition": right_edges[action].id if action in right_edges else None}
            if action not in left_edges or action not in right_edges:
                witness = {"reason": "enabled_action_mismatch", "trace": [*history, step]}
                break
            queue.append((left_edges[action].target, right_edges[action].target, depth+1, [*history, step]))
        if witness:
            break
    return {"version": "finite-transition-differential-v1", "horizon": request.horizon,
            "status": "different" if witness else "no_difference_within_bound",
            "paired_states_checked": checked, "finite_reachable_pair_closure_complete": not witness and not boundary,
            "counterexample": witness, "scope": SCOPE}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown transition operation")
    await ctx.require_consent("simulation")
    request, sources = OPERATIONS[operation].model_validate(payload), Sources(ctx)
    if isinstance(request, Define):
        result = approval_payload(request, await bind_approval(sources, request), version=VERSION,
                                  authority="owner_reviewed_finite_transition_graph")
        kind, dependencies = "transition.model", parents(request)
    elif isinstance(request, Check):
        approved, saved = await read_approved(sources, request.model_id, "transition.model", Define, VERSION, request.model_sha256)
        result = {"version": "checked-transition-result-v1", "operation": operation,
                  "request": request.model_dump(mode="json"), "source_bindings": saved["source_bindings"],
                  "result": await asyncio.to_thread(check_model, approved.model, request)}
        kind, dependencies = "transition.check", [request.model_id]
    else:
        left, ldata = await read_approved(sources, request.left_model_id, "transition.model", Define, VERSION, request.left_sha256)
        right, rdata = await read_approved(sources, request.right_model_id, "transition.model", Define, VERSION, request.right_sha256)
        result = {"version": "checked-transition-result-v1", "operation": operation,
                  "request": request.model_dump(mode="json"), "source_bindings": ldata["source_bindings"]+rdata["source_bindings"],
                  "result": await asyncio.to_thread(compare_models, left.model, right.model, request)}
        kind, dependencies = "transition.differential", [request.left_model_id, request.right_model_id]
    await sources.revalidate()
    rid = await save_record(ctx, kind, result, dependencies)
    return {"record_id": str(rid), "payload_sha256": sha(result), **result}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("simulation")
    sources = Sources(ctx)
    record = await sources.get(record_id)
    saved = record["payload"]
    operation = saved.get("operation")
    if operation not in ("transition.check", "transition.differential") or record["kind"] != operation or saved.get("version") != "checked-transition-result-v1":
        raise ValueError("Only a checked transition result is eligible")
    request = OPERATIONS[operation].model_validate(saved["request"])
    if isinstance(request, Check):
        approved, model_record = await read_approved(sources, request.model_id, "transition.model", Define, VERSION, request.model_sha256)
        models, bindings = [approved], model_record["source_bindings"]
        computed = await asyncio.to_thread(check_model, approved.model, request)
    else:
        left, ldata = await read_approved(sources, request.left_model_id, "transition.model", Define, VERSION, request.left_sha256)
        right, rdata = await read_approved(sources, request.right_model_id, "transition.model", Define, VERSION, request.right_sha256)
        models, bindings = [left, right], ldata["source_bindings"]+rdata["source_bindings"]
        computed = await asyncio.to_thread(compare_models, left.model, right.model, request)
    if computed != saved["result"] or bindings != saved["source_bindings"]:
        raise ValueError("Stored transition result did not replay exactly")
    await sources.revalidate()
    return {"record_id": str(record_id), "models": [m.model.model_dump(mode="json") for m in models],
            "assumptions": [m.assumptions for m in models], "request": saved["request"], "result": computed,
            "source_bindings": bindings, "scope": SCOPE, "deterministic_replay_verified": True}
