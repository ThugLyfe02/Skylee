"""Passive finite-state learning from explicitly authorized labeled traces.

This module performs no live probing. Greedy consistency-preserving state
merges produce a hypothesis; exact DFA language comparison concerns the two
finite encodings and does not identify a competitor's hidden implementation.
"""
from __future__ import annotations

import asyncio
from collections import deque
from uuid import UUID

from pydantic import Field, StrictBool, StrictInt, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, save_replay_record, sha
from .survival import strict_json

VERSION = "source-bound-passive-dfa-v1"
SCOPE = "Consistent finite-state hypotheses from supplied authorized observations; no active network probing, hidden architecture reconstruction, or universal behavioral identification."
SYMBOL = r"^[A-Za-z0-9_.:/-]{1,32}$"


class Trace(Request):
    symbols: list[str] = Field(max_length=24)
    accepted: StrictBool

    @model_validator(mode="after")
    def symbols_valid(self):
        import re
        if any(not re.fullmatch(SYMBOL, token) for token in self.symbols):
            raise ValueError("Trace symbol is outside the bounded alphabet")
        return self


class Learn(Request):
    observations: list[Quote] = Field(min_length=2, max_length=64)
    assumptions: str = Field(min_length=20, max_length=3000)
    authorized_observations_approved: StrictBool
    max_merge_attempts: StrictInt = Field(default=256, ge=1, le=1024)

    @model_validator(mode="after")
    def approved(self):
        if not self.authorized_observations_approved or sum(len(q.text.encode()) for q in self.observations) > 32000:
            raise ValueError("Approved, bounded observations are required")
        return self


class Check(Request):
    left_id: UUID
    right_id: UUID
    max_product_states: StrictInt = Field(default=4096, ge=4, le=16384)


class Predict(Request):
    model_id: UUID
    traces: list[Quote] = Field(min_length=1, max_length=16)

    @model_validator(mode="after")
    def bounded(self):
        if sum(len(q.text.encode()) for q in self.traces) > 16000:
            raise ValueError("Trace prediction source budget exceeded")
        return self


OPERATIONS = {"automata.learn": Learn, "automata.check": Check, "automata.predict": Predict}
CONSENTS = {operation: "simulation" for operation in OPERATIONS}


def parsed(request: Learn):
    traces = [Trace.model_validate(strict_json(q.text)) for q in request.observations]
    if len({tuple(t.symbols) for t in traces}) != len(traces):
        raise ValueError("Duplicate or conflicting trace labels")
    if {t.accepted for t in traces} != {True, False}:
        raise ValueError("Passive inference requires both accepted and rejected traces")
    alphabet = sorted({symbol for trace in traces for symbol in trace.symbols})
    if not 1 <= len(alphabet) <= 8:
        raise ValueError("The finite alphabet must contain one through eight symbols")
    return traces, alphabet


def _run(graph, trace):
    state = graph["initial"]
    for symbol in trace:
        state = graph["transitions"].get(state, {}).get(symbol)
        if state is None:
            return False
    return graph["labels"].get(state) is True


def _merge(graph, left, right):
    parent = {state: state for state in graph["transitions"]}
    transitions = {state: dict(edges) for state, edges in graph["transitions"].items()}
    labels = dict(graph["labels"])

    def find(state):
        while parent[state] != state:
            parent[state] = parent[parent[state]]
            state = parent[state]
        return state

    pending = [(left, right)]
    while pending:
        a, b = map(find, pending.pop())
        if a == b:
            continue
        a, b = sorted((a, b))
        la, lb = labels.get(a), labels.get(b)
        if la is not None and lb is not None and la != lb:
            return None
        parent[b] = a
        labels[a] = la if la is not None else lb
        for symbol, target in transitions[b].items():
            if symbol in transitions[a]:
                pending.append((transitions[a][symbol], target))
            else:
                transitions[a][symbol] = target
    representatives = {state: find(state) for state in parent}
    new = {"initial": find(graph["initial"]), "transitions": {}, "labels": {}}
    for state in sorted(set(representatives.values())):
        new["transitions"][state] = {symbol: find(target) for symbol, target in transitions[state].items()}
        new["labels"][state] = labels.get(state)
    return new, representatives


def _access(graph):
    paths = {graph["initial"]: ()}
    queue = deque([graph["initial"]])
    while queue:
        state = queue.popleft()
        for symbol, target in sorted(graph["transitions"][state].items()):
            if target not in paths:
                paths[target] = (*paths[state], symbol)
                queue.append(target)
    return paths


def minimize(graph, alphabet):
    """Complete with a rejecting sink, refine right languages, then BFS number."""
    access = _access(graph)
    states = sorted(access)
    sink = max(states)+1
    all_states = states+[sink]
    transitions = {state: {symbol: graph["transitions"].get(state, {}).get(symbol, sink) for symbol in alphabet} for state in all_states}
    accepting = {state for state in states if graph["labels"].get(state) is True}
    partitions = [part for part in [accepting, set(all_states)-accepting] if part]
    while True:
        groups = {state: i for i, part in enumerate(partitions) for state in part}
        refined = []
        for part in partitions:
            buckets = {}
            for state in sorted(part):
                signature = tuple(groups[transitions[state][symbol]] for symbol in alphabet)
                buckets.setdefault(signature, set()).add(state)
            refined.extend(buckets.values())
        if len(refined) == len(partitions):
            break
        partitions = refined
    groups = {state: i for i, part in enumerate(partitions) for state in part}
    root = groups[graph["initial"]]
    numbered, queue, rows = {root: 0}, deque([root]), []
    while queue:
        group = queue.popleft()
        state = min(partitions[group])
        row = {"id": numbered[group], "accepting": state in accepting, "transitions": {}}
        for symbol in alphabet:
            target = groups[transitions[state][symbol]]
            if target not in numbered:
                numbered[target] = len(numbered)
                queue.append(target)
            row["transitions"][symbol] = numbered[target]
        rows.append(row)
    return {"alphabet": alphabet, "initial": 0, "states": rows,
        "undefined_observations": "Completed as rejecting in this hypothesis; rejection is not a claim about unseen real behavior"}


def predict(model, symbols):
    if not isinstance(symbols, list) or len(symbols) > 256 or any(not isinstance(x, str) for x in symbols):
        raise ValueError("Invalid bounded trace")
    states, state, path = {row["id"]: row for row in model["states"]}, model["initial"], [model["initial"]]
    for symbol in symbols:
        if symbol not in model["alphabet"]:
            raise ValueError("Trace contains a symbol outside the learned alphabet")
        state = states[state]["transitions"][symbol]
        path.append(state)
    return {"symbols": symbols, "accepted_by_hypothesis": states[state]["accepting"], "state_path": path}


def learn(request: Learn) -> dict:
    traces, alphabet = parsed(request)
    graph = {"initial": 0, "transitions": {0: {}}, "labels": {}}
    for trace in sorted(traces, key=lambda t: (len(t.symbols), t.symbols)):
        state = 0
        for symbol in trace.symbols:
            if symbol not in graph["transitions"][state]:
                if len(graph["transitions"]) >= 128:
                    raise ValueError("Prefix tree exceeds 128 states")
                target = len(graph["transitions"])
                graph["transitions"][state][symbol] = target
                graph["transitions"][target] = {}
            state = graph["transitions"][state][symbol]
        graph["labels"][state] = trace.accepted
    initial_states, red, attempts, merged = len(graph["transitions"]), {0}, 0, 0
    exhausted = False
    while True:
        access = _access(graph)
        blue = {target for state in red for target in graph["transitions"][state].values()}-red
        if not blue:
            break
        chosen = min(blue, key=lambda state: (len(access[state]), access[state]))
        accepted_merge = False
        for target in sorted(red, key=lambda state: (len(access[state]), access[state])):
            if attempts >= request.max_merge_attempts:
                exhausted = True
                break
            attempts += 1
            candidate = _merge(graph, target, chosen)
            if candidate is None:
                continue
            changed, representatives = candidate
            if any(_run(changed, trace.symbols) != trace.accepted for trace in traces):
                continue
            graph = changed
            red = {representatives[state] for state in red}
            merged += 1
            accepted_merge = True
            break
        if exhausted:
            break
        if not accepted_merge:
            red.add(chosen)
    model = minimize(graph, alphabet)
    if any(predict(model, trace.symbols)["accepted_by_hypothesis"] != trace.accepted for trace in traces):
        raise ValueError("Minimized automaton violates an observed label")
    return {"model": model, "prefix_tree_states": initial_states, "minimal_hypothesis_states": len(model["states"]),
        "merge_attempts": attempts, "accepted_merges": merged, "merge_budget_exhausted": exhausted,
        "observed_trace_count": len(traces), "training_consistency_verified": True,
        "method": "Greedy red/blue state merging with explicit label-consistency checks followed by DFA partition refinement",
        "minimality_scope": "Minimal language-equivalent representation of this learned hypothesis, not a smallest model of the unknown system",
        "identification_of_actual_system_verified": False}


def language_check(left, right, maximum):
    if left["alphabet"] != right["alphabet"]:
        raise ValueError("Exact comparison requires the same declared alphabet")
    ls = {state["id"]: state for state in left["states"]}
    rs = {state["id"]: state for state in right["states"]}
    start = (left["initial"], right["initial"])
    parents, queue = {start: None}, deque([start])
    limited = False
    while queue:
        pair = queue.popleft()
        if ls[pair[0]]["accepting"] != rs[pair[1]]["accepting"]:
            cursor, witness = pair, []
            while parents[cursor] is not None:
                cursor, token = parents[cursor]
                witness.append(token)
            witness.reverse()
            return {"equivalent": False, "status": "shortest_distinguishing_trace_found", "witness": witness,
                "left_accepts": ls[pair[0]]["accepting"], "right_accepts": rs[pair[1]]["accepting"],
                "visited_product_states": len(parents), "complete_language_check": False}
        for token in left["alphabet"]:
            target = ls[pair[0]]["transitions"][token], rs[pair[1]]["transitions"][token]
            if target in parents:
                continue
            if len(parents) >= maximum:
                limited = True
                continue
            parents[target] = (pair, token)
            queue.append(target)
    return {"equivalent": None if limited else True, "status": "inconclusive_product_state_budget" if limited else "finite_languages_equivalent",
        "witness": None, "visited_product_states": len(parents), "complete_language_check": not limited}


async def replay(sources, identifier):
    record = await sources.get(identifier, "automata.model")
    request = Learn.model_validate(record["payload"]["request"])
    bindings = [await sources.quote(q) for q in request.observations]
    value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings,
        "result": await asyncio.to_thread(learn, request), "scope": SCOPE}
    if canonical(value) != canonical(record["payload"]):
        raise ValueError("Automaton differs from consistency-preserving source replay")
    return value


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown automata operation")
    await ctx.require_consent("simulation")
    request = OPERATIONS[operation].model_validate(payload)
    sources = Sources(ctx)
    if isinstance(request, Learn):
        bindings = [await sources.quote(q) for q in request.observations]
        result = await asyncio.to_thread(learn, request)
        kind, parents = "automata.model", [q.source_id for q in request.observations]
    elif isinstance(request, Check):
        left, right = await replay(sources, request.left_id), await replay(sources, request.right_id)
        bindings = left["source_bindings"]+right["source_bindings"]
        result = {**await asyncio.to_thread(language_check, left["result"]["model"], right["result"]["model"], request.max_product_states),
            "left_payload_sha256": sha(left), "right_payload_sha256": sha(right)}
        kind, parents = "automata.comparison", [request.left_id, request.right_id]
    else:
        model = await replay(sources, request.model_id)
        bindings = model["source_bindings"]+[await sources.quote(q) for q in request.traces]
        traces = [strict_json(q.text) for q in request.traces]
        if any(not isinstance(trace, dict) or set(trace) != {"symbols"} for trace in traces):
            raise ValueError("Prediction source must contain only a symbols array")
        result = {"model_payload_sha256": sha(model), "predictions": [predict(model["result"]["model"], row["symbols"]) for row in traces], "real_system_behavior_verified": False}
        kind, parents = "automata.predictions", [request.model_id]+[q.source_id for q in request.traces]
    value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": bindings, "result": result, "scope": SCOPE}
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "payload_sha256": sha(value), **value}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("simulation")
    sources = Sources(ctx)
    record = await sources.get(record_id)
    if record["kind"] == "automata.model":
        value = await replay(sources, UUID(str(record_id)))
        assumptions = [value["request"]["assumptions"]]
        alphabet = value["result"]["model"]["alphabet"]
    elif record["kind"] == "automata.comparison":
        request = Check.model_validate(record["payload"]["request"])
        left, right = await replay(sources, request.left_id), await replay(sources, request.right_id)
        assumptions = [left["request"]["assumptions"], right["request"]["assumptions"]]
        alphabet = left["result"]["model"]["alphabet"]
        value = {"version": VERSION, "request": request.model_dump(mode="json"), "source_bindings": left["source_bindings"]+right["source_bindings"],
            "result": {**await asyncio.to_thread(language_check, left["result"]["model"], right["result"]["model"], request.max_product_states),
                "left_payload_sha256": sha(left), "right_payload_sha256": sha(right)}, "scope": SCOPE}
        if canonical(value) != canonical(record["payload"]):
            raise ValueError("Automaton comparison differs from finite product replay")
    else:
        raise ValueError("Not a replayable finite automata computation")
    await sources.revalidate()
    result = {k: v for k, v in value["result"].items() if k != "model"}
    return {"record_id": str(record_id), "kind": record["kind"], "result": result,
        "assumptions": assumptions, "alphabet": alphabet,
        "source_bindings": value["source_bindings"], "scope": SCOPE,
        "verification": {"deterministic_replay_matches": True, "sources_revalidated": True}}
