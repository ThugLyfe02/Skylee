"""Seeded virtual message/state simulation of a reviewed finite system model.

This executes the declared integer transition model, never uploaded production
code, Terraform, eBPF, shell or network traffic. Failure witnesses are model
counterexamples; successful runs do not qualify a real deployment.
"""
from __future__ import annotations

import asyncio
import hashlib
import heapq
from typing import Literal
from uuid import UUID

from pydantic import Field, StrictBool, StrictInt, model_validator

from .belief_design import Approval, Budget, SHA, approval_payload, bind_approval, parents, read_approved
from .documents import Request
from .frontier_common import Sources, save_replay_record, sha
from .numeric_dsl import compile_expression

VERSION = "finite-integer-message-chaos-v1"
ID = r"^[A-Za-z][A-Za-z0-9]{0,23}$"
SCOPE = {"production_code_executed": False, "real_network_or_kernel_faults_injected": False,
         "exhaustive_model_checking": False, "real_system_safety_proven": False,
         "authority": "seeded_bounded_execution_of_owner_reviewed_transition_model"}


def expression(text, names):
    tree = compile_expression(text, names)
    pending = [tree]
    while pending:
        node = pending.pop()
        if node["op"] not in {"number", "name", "add", "sub", "mul", "neg", "pos", "min", "max", "abs"}:
            raise ValueError("Simulation arithmetic permits bounded integer add/subtract/multiply/min/max/abs only")
        if node["op"] == "number" and (int(node["value"]) != node["value"] or abs(node["value"]) > 1_000_000):
            raise ValueError("Simulation literals must be integers within one million")
        pending.extend(node.get("args", []))
    return tree


def evaluate(tree, values):
    op = tree["op"]
    if op == "number":
        return int(tree["value"])
    if op == "name":
        return values[tree["name"]]
    args = [evaluate(x, values) for x in tree["args"]]
    if op == "add": value = args[0]+args[1]
    elif op == "sub": value = args[0]-args[1]
    elif op == "mul": value = args[0]*args[1]
    elif op == "neg": value = -args[0]
    elif op == "pos": value = args[0]
    elif op == "abs": value = abs(args[0])
    elif op == "min": value = min(args)
    elif op == "max": value = max(args)
    else: raise ValueError("Unknown integer simulation opcode")
    if abs(value) > 10**12:
        raise ValueError("Simulation integer arithmetic exceeds one trillion")
    return value


class Variable(Request):
    name: str = Field(pattern=ID)
    minimum: StrictInt = Field(ge=-1_000_000, le=1_000_000)
    maximum: StrictInt = Field(ge=-1_000_000, le=1_000_000)
    initial: StrictInt = Field(ge=-1_000_000, le=1_000_000)
    durable: StrictBool = True

    @model_validator(mode="after")
    def valid(self):
        if not self.minimum <= self.initial <= self.maximum or self.name in {"value", "tick"}:
            raise ValueError("Variable initial value/range/reserved name is invalid")
        return self


class Condition(Request):
    left: str = Field(min_length=1, max_length=200)
    relation: Literal["eq", "ne", "le", "ge", "lt", "gt"]
    right: str = Field(min_length=1, max_length=200)


class Emission(Request):
    target: str = Field(pattern=ID)
    event: str = Field(pattern=ID)
    value: str = Field(default="value", min_length=1, max_length=200)
    delay_ticks: StrictInt = Field(default=1, ge=1, le=1000)


class Handler(Request):
    event: str = Field(pattern=ID)
    when: list[Condition] = Field(default_factory=list, max_length=8)
    assign: dict[str, str] = Field(default_factory=dict, max_length=8)
    emit: list[Emission] = Field(default_factory=list, max_length=4)


class Machine(Request):
    id: str = Field(pattern=ID)
    variables: list[Variable] = Field(min_length=1, max_length=8)
    handlers: list[Handler] = Field(min_length=1, max_length=8)


class Message(Request):
    target: str = Field(pattern=ID)
    event: str = Field(pattern=ID)
    value: StrictInt = Field(default=0, ge=-1_000_000, le=1_000_000)
    at_tick: StrictInt = Field(default=0, ge=0, le=10_000)


class Invariant(Condition):
    id: str = Field(pattern=ID)
    interpretation: str = Field(min_length=12, max_length=1000)


class Define(Approval):
    title: str = Field(min_length=4, max_length=200)
    machines: list[Machine] = Field(min_length=1, max_length=8)
    initial_messages: list[Message] = Field(min_length=1, max_length=32)
    invariants: list[Invariant] = Field(min_length=1, max_length=16)
    terminal_conditions: list[Invariant] = Field(default_factory=list, max_length=8)

    @model_validator(mode="after")
    def finite(self):
        machines = {m.id: m for m in self.machines}
        if len(machines) != len(self.machines):
            raise ValueError("Machine identifiers must be unique")
        global_names = {f"{m.id}_{v.name}" for m in self.machines for v in m.variables}|{"tick"}
        for machine in self.machines:
            names = {v.name for v in machine.variables}
            if len(names) != len(machine.variables) or len({h.event for h in machine.handlers}) != len(machine.handlers):
                raise ValueError("Local variable names and handler events must be unique")
            for handler in machine.handlers:
                for condition in handler.when:
                    expression(condition.left, names|{"value", "tick"})
                    expression(condition.right, names|{"value", "tick"})
                if not set(handler.assign) <= names:
                    raise ValueError("Assignments may update only declared local variables")
                for text in handler.assign.values():
                    expression(text, names|{"value", "tick"})
                for emission in handler.emit:
                    expression(emission.value, names|{"value", "tick"})
                    if emission.target not in machines or emission.event not in {h.event for h in machines[emission.target].handlers}:
                        raise ValueError("Emission must target a declared handler")
        for message in self.initial_messages:
            if message.target not in machines or message.event not in {h.event for h in machines[message.target].handlers}:
                raise ValueError("Initial message must target a declared handler")
        checks = self.invariants+self.terminal_conditions
        if len({c.id for c in checks}) != len(checks):
            raise ValueError("Invariant and terminal-condition identifiers must be unique")
        for condition in checks:
            expression(condition.left, global_names)
            expression(condition.right, global_names)
        return self


class Fault(Request):
    id: str = Field(pattern=ID)
    kind: Literal["drop", "duplicate", "delay", "crash", "recover"]
    target: str = Field(pattern=ID)
    event: str | None = Field(default=None, pattern=ID)
    start_tick: StrictInt = Field(ge=0, le=10_000)
    end_tick: StrictInt = Field(ge=0, le=10_000)
    probability_basis_points: StrictInt = Field(default=10_000, ge=0, le=10_000)
    delay_ticks: StrictInt = Field(default=1, ge=1, le=1000)

    @model_validator(mode="after")
    def valid(self):
        if self.end_tick < self.start_tick:
            raise ValueError("Fault interval is reversed")
        if self.kind in {"crash", "recover"} and (self.event is not None or self.probability_basis_points != 10_000 or self.end_tick != self.start_tick):
            raise ValueError("Crash/recovery is a deterministic point event without a message filter")
        return self


class Run(Request):
    model_id: UUID
    model_sha256: str = Field(pattern=SHA)
    seeds: list[StrictInt] = Field(default_factory=lambda: [1], min_length=1, max_length=8)
    faults: list[Fault] = Field(default_factory=list, max_length=16)
    horizon_ticks: StrictInt = Field(default=100, ge=1, le=10_000)
    maximum_events: StrictInt = Field(default=128, ge=1, le=256)

    @model_validator(mode="after")
    def finite(self):
        if len(set(self.seeds)) != len(self.seeds) or any(not 0 <= s < 2**32 for s in self.seeds):
            raise ValueError("Seeds must be distinct uint32 integers")
        if len({f.id for f in self.faults}) != len(self.faults):
            raise ValueError("Fault identifiers must be unique")
        if any(f.end_tick > self.horizon_ticks for f in self.faults):
            raise ValueError("Faults must lie within the requested horizon")
        return self


OPERATIONS = {"chaos.define": Define, "chaos.run": Run}
CONSENTS = {name: "simulation" for name in OPERATIONS}


def random_word(seed, *parts):
    # Stable across Python versions, independent of process hash randomization.
    body = ":".join([str(seed), *(str(p) for p in parts)]).encode()
    return int.from_bytes(hashlib.sha256(b"skylee-chaos-v1\x00"+body).digest()[:8], "big")


def compare(left, relation, right):
    return {"eq": left == right, "ne": left != right, "le": left <= right,
            "ge": left >= right, "lt": left < right, "gt": left > right}[relation]


def simulation(model: Define, request: Run, seed: int, *, baseline=False):
    machines = {m.id: m for m in model.machines}
    for fault in request.faults:
        if fault.target not in machines or fault.event is not None and fault.event not in {h.event for h in machines[fault.target].handlers}:
            raise ValueError("Fault targets an unknown machine/event")
    state = {m.id: {v.name: v.initial for v in m.variables} for m in model.machines}
    alive = {m.id: True for m in model.machines}
    handlers = {}
    for machine in model.machines:
        names = set(state[machine.id])|{"value", "tick"}
        for handler in machine.handlers:
            handlers[(machine.id, handler.event)] = {
                "when": [(expression(c.left, names), c.relation, expression(c.right, names)) for c in handler.when],
                "assign": {key: expression(text, names) for key, text in handler.assign.items()},
                "emit": [(e.target, e.event, expression(e.value, names), e.delay_ticks) for e in handler.emit]}
    global_names = {f"{m}_{v}" for m, values in state.items() for v in values}|{"tick"}
    checks = {c.id: (expression(c.left, global_names), c.relation, expression(c.right, global_names)) for c in model.invariants+model.terminal_conditions}
    queue, trace, sequence, tick = [], [], 0, 0
    budget = Budget(500_000, seconds=10)

    def enqueue(time, kind, target, event, value=0, network_applied=False):
        nonlocal sequence
        if len(queue) >= 1024:
            raise ValueError("Simulation queue exceeds 1,024 events")
        sequence += 1
        tie = random_word(seed, "ordering", sequence)
        heapq.heappush(queue, (time, 0 if kind != "message" else 1, tie, sequence,
                               kind, target, event, value, network_applied))

    def global_state():
        return {**{f"{m}_{v}": value for m, values in state.items() for v, value in values.items()}, "tick": tick}

    def failures(conditions):
        values, failed = global_state(), []
        for condition in conditions:
            left, relation, right = checks[condition.id]
            a, b = evaluate(left, values), evaluate(right, values)
            if not compare(a, relation, b):
                failed.append({"id": condition.id, "left_value": a, "relation": relation, "right_value": b})
        return failed

    for message in model.initial_messages:
        enqueue(message.at_tick, "message", message.target, message.event, message.value)
    faults = [] if baseline else sorted(request.faults, key=lambda f: f.id)
    for fault in faults:
        if fault.kind in {"crash", "recover"}:
            enqueue(fault.start_tick, fault.kind, fault.target, fault.id)
    violation = failures(model.invariants)
    status = "invariant_violation" if violation else None
    covered, last_frame = set(), None
    while queue and status is None:
        budget.tick()
        if len(trace) >= request.maximum_events:
            status = "event_budget_exhausted"
            break
        time, _, _, identity, kind, target, event, value, applied = heapq.heappop(queue)
        if time > request.horizon_ticks:
            heapq.heappush(queue, (time, 1, random_word(seed, "ordering", identity), identity, kind, target, event, value, applied))
            status = "horizon_reached"
            break
        tick = time
        frame = {"tick": tick, "sequence": identity, "kind": kind, "target": target, "event": event}
        if kind == "crash":
            alive[target] = False
            resets = {v.name: v.initial for v in machines[target].variables if not v.durable}
            state[target].update(resets)
            frame["volatile_reset"] = resets
        elif kind == "recover":
            alive[target] = True
        else:
            frame["value"] = value
            actions, delayed, dropped = [], 0, False
            if not applied:
                for fault in faults:
                    if fault.kind in {"crash", "recover"} or fault.target != target or fault.event is not None and fault.event != event or not fault.start_tick <= tick <= fault.end_tick:
                        continue
                    if random_word(seed, "fault", identity, fault.id) % 10_000 >= fault.probability_basis_points:
                        continue
                    actions.append(fault.id)
                    if fault.kind == "drop": dropped = True
                    elif fault.kind == "delay": delayed += fault.delay_ticks
                    elif fault.kind == "duplicate": enqueue(tick+fault.delay_ticks, "message", target, event, value, True)
            frame["faults"] = actions
            if dropped:
                frame["outcome"] = "network_dropped"
            elif delayed:
                enqueue(tick+delayed, "message", target, event, value, True)
                frame["outcome"] = "network_delayed"
            elif not alive[target]:
                frame["outcome"] = "target_crashed_message_lost"
            else:
                handler = handlers[(target, event)]
                values = {**state[target], "value": value, "tick": tick}
                if all(compare(evaluate(a, values), relation, evaluate(b, values)) for a, relation, b in handler["when"]):
                    updates = {key: evaluate(tree, values) for key, tree in handler["assign"].items()}
                    bad = [v.name for v in machines[target].variables if v.name in updates and not v.minimum <= updates[v.name] <= v.maximum]
                    if bad:
                        frame["outcome"] = "declared_variable_bounds_violated"
                        frame["attempted_updates"] = updates
                        violation = [{"id": "variable_bounds", "variables": bad}]
                        status = "invariant_violation"
                    else:
                        # Handler writes are simultaneous. Emission values read
                        # the same pre-transition snapshot, explicitly.
                        emissions = [(t, e, evaluate(tree, values), d) for t, e, tree, d in handler["emit"]]
                        if any(abs(v) > 1_000_000 for _, _, v, _ in emissions):
                            raise ValueError("Emitted message value exceeds its declared bound")
                        state[target].update(updates)
                        frame["outcome"], frame["updates"] = "handled", updates
                        covered.add((target, event))
                        for to, message, amount, delay in emissions:
                            enqueue(tick+delay, "message", to, message, amount)
                else:
                    frame["outcome"] = "guard_rejected"
        trace.append(frame)
        last_frame = frame
        if status is None:
            violation = failures(model.invariants)
            if violation:
                status = "invariant_violation"
    if status is None:
        status = "quiescent"
    # Evaluate time-dependent invariants at the terminal observation horizon
    # when the run is incomplete or quiescent; this avoids success at tick zero.
    if status != "invariant_violation":
        tick = request.horizon_ticks if status in {"quiescent", "horizon_reached"} else tick
        violation = failures(model.invariants)
        if violation:
            status = "invariant_violation"
    terminal = failures(model.terminal_conditions)
    return {"seed": seed, "baseline": baseline, "status": status, "observed_until_tick": tick,
            "final_state": state, "alive": alive, "processed_events": len(trace), "pending_events": len(queue),
            "handler_coverage": [list(v) for v in sorted(covered)], "declared_handlers": len(handlers),
            "invariant_failures": violation, "terminal_condition_failures": terminal,
            "terminal_conditions_met": not terminal, "complete_within_declared_bounds": status == "quiescent",
            "first_failure_after": last_frame if violation else None,
            "trace": trace, "trace_sha256": sha(trace)}


def run_result(model, request):
    runs = []
    for seed in request.seeds:
        baseline = simulation(model, request, seed, baseline=True)
        perturbed = simulation(model, request, seed)
        runs.append({"seed": seed, "baseline": baseline, "faulted": perturbed,
                     "faults_exposed_invariant_failure": not baseline["invariant_failures"] and bool(perturbed["invariant_failures"]),
                     "faults_exposed_terminal_failure": not baseline["terminal_condition_failures"] and bool(perturbed["terminal_condition_failures"])})
    return {"runs": runs, "seeds_tested": len(runs), "scope": SCOPE,
            "handler_semantics": "atomic simultaneous local integer writes; emissions read pre-transition state; crash resets volatile variables; messages to crashed nodes are lost",
            "scheduler_semantics": "virtual ticks, node-fault events before messages, SHA-256 seeded tie order; each delivered network event applies matching fault rules once",
            "fault_order": "lexicographic fault ID; duplicate emissions survive a simultaneous drop of the original message",
            "all_tested_runs_satisfied_conditions": all(not row["faulted"]["invariant_failures"] and not row["faulted"]["terminal_condition_failures"] and row["faulted"]["complete_within_declared_bounds"] for row in runs)}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown chaos operation")
    await ctx.require_consent("simulation")
    request, sources = OPERATIONS[operation].model_validate(payload), Sources(ctx)
    if isinstance(request, Define):
        result = approval_payload(request, await bind_approval(sources, request), version=VERSION,
                                  authority="owner_reviewed_finite_integer_transition_model")
        kind, dependencies = "chaos.model", parents(request)
    else:
        model, defined = await read_approved(sources, request.model_id, "chaos.model", Define, VERSION, request.model_sha256)
        result = {"version": "checked-finite-chaos-v1", "request": request.model_dump(mode="json"),
                  "source_bindings": defined["source_bindings"], "result": await asyncio.to_thread(run_result, model, request)}
        kind, dependencies = "chaos.run", [request.model_id]
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, result, dependencies)
    return {"record_id": str(identifier), "payload_sha256": sha(result), **result}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("simulation")
    sources = Sources(ctx)
    saved = (await sources.get(record_id, "chaos.run"))["payload"]
    if saved.get("version") != "checked-finite-chaos-v1":
        raise ValueError("Unknown chaos result version")
    request = Run.model_validate(saved["request"])
    model, defined = await read_approved(sources, request.model_id, "chaos.model", Define, VERSION, request.model_sha256)
    replay = await asyncio.to_thread(run_result, model, request)
    if replay != saved["result"] or defined["source_bindings"] != saved["source_bindings"]:
        raise ValueError("Chaos result failed deterministic replay")
    await sources.revalidate()
    summary = {**replay, "runs": [{**row, "baseline": {k: v for k, v in row["baseline"].items() if k != "trace"},
                                        "faulted": {k: v for k, v in row["faulted"].items() if k != "trace"}}
                                  for row in replay["runs"]]}
    return {"record_id": str(record_id), "result": summary, "assumptions": model.assumptions,
            "invariant_interpretations": [c.model_dump(mode="json") for c in model.invariants+model.terminal_conditions],
            "source_bindings": defined["source_bindings"], "scope": SCOPE, "deterministic_replay_verified": True}
