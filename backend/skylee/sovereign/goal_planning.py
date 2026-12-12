"""Finite inverse planning over explicitly declared goals and owner observations."""
from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime, timezone
from uuid import UUID

from pydantic import Field, StrictBool, model_validator

from .documents import Request
from .frontier_common import Quote, Sources, sha, save_replay_record

NAME = r"^[A-Za-z][A-Za-z0-9_]{0,47}$"
VERSION = "finite-owner-inverse-planning-v1"


class Transition(Request):
    state: str = Field(pattern=NAME)
    action: str = Field(pattern=NAME)
    next_states: dict[str, float] = Field(min_length=1, max_length=16)


class Goal(Request):
    id: str = Field(pattern=NAME)
    description: str = Field(min_length=1, max_length=1000)
    prior: float = Field(ge=0, le=1)
    rewards: list[float] = Field(min_length=1, max_length=64)


class Define(Request):
    states: list[str] = Field(min_length=2, max_length=16)
    terminal_states: list[str] = Field(default_factory=list, max_length=16)
    transitions: list[Transition] = Field(min_length=1, max_length=64)
    goals: list[Goal] = Field(min_length=2, max_length=8)
    horizon: int = Field(default=6, ge=1, le=12)
    discount: float = Field(default=0.95, ge=0, le=1)
    rationality: float = Field(default=1.0, ge=0, le=20)
    source_quotes: list[Quote] = Field(min_length=1, max_length=24)
    owner_approved: StrictBool
    modeling_assumptions: str = Field(min_length=20, max_length=4000)

    @model_validator(mode="after")
    def finite_model(self):
        import re
        if not self.owner_approved or len(set(self.states)) != len(self.states):
            raise ValueError("A unique state set and explicit model approval are required")
        if any(not re.fullmatch(NAME, state) for state in self.states):
            raise ValueError("Invalid state identifier")
        terminal = set(self.terminal_states)
        if len(terminal) != len(self.terminal_states) or not terminal <= set(self.states):
            raise ValueError("Unknown or repeated terminal state")
        pairs = [(x.state, x.action) for x in self.transitions]
        if len(set(pairs)) != len(pairs):
            raise ValueError("State/action transitions must be unique")
        if {x.state for x in self.transitions} != set(self.states) - terminal:
            raise ValueError("Every nonterminal state needs actions; terminal states have none")
        for row in self.transitions:
            if (not set(row.next_states) <= set(self.states)
                    or any(not math.isfinite(p) or not 0 <= p <= 1 for p in row.next_states.values())
                    or not math.isclose(sum(row.next_states.values()), 1, abs_tol=1e-10, rel_tol=0)):
                raise ValueError("Transition probabilities must be a normalized distribution")
        if (len({g.id for g in self.goals}) != len(self.goals)
                or not math.isclose(sum(g.prior for g in self.goals), 1, abs_tol=1e-10, rel_tol=0)):
            raise ValueError("Goals require unique identifiers and normalized priors")
        for goal in self.goals:
            if len(goal.rewards) != len(self.transitions) or any(not math.isfinite(x) or abs(x) > 100 for x in goal.rewards):
                raise ValueError("Each goal must declare one bounded reward per transition row")
        return self


class Observation(Request):
    episode_id: UUID
    step: int = Field(ge=0, le=11)
    state: str = Field(pattern=NAME)
    action: str = Field(pattern=NAME)
    observed_at: datetime
    evidence: Quote

    @model_validator(mode="after")
    def dated(self):
        if self.observed_at.tzinfo is None:
            raise ValueError("Observations require timezone-aware times")
        return self


class Infer(Request):
    model_id: UUID
    model_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    observations: list[Observation] = Field(min_length=1, max_length=64)
    next_state: str = Field(pattern=NAME)
    next_step: int = Field(default=0, ge=0, le=11)
    owner_confirmed_observations: StrictBool


class Confirm(Request):
    inference_id: UUID
    inference_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    selected_goal: str = Field(pattern=NAME)
    owner_confirmed: StrictBool
    note: str = Field(min_length=10, max_length=2000)


OPERATIONS = {"goal.define": Define, "goal.infer": Infer, "goal.confirm": Confirm}
CONSENTS = {name: "memory" for name in OPERATIONS}


def softmax(values):
    maximum = max(values)
    weights = [math.exp(x - maximum) for x in values]
    total = math.fsum(weights)
    return [x / total for x in weights]


def policies(model: Define):
    """Finite-horizon Bellman-optimal Q, with an explicitly assumed choice noise."""
    rows = defaultdict(list)
    for i, row in enumerate(model.transitions):
        rows[row.state].append((i, row))
    result = {}
    for goal in model.goals:
        previous = {s: 0.0 for s in model.states}
        horizons = {}
        for horizon in range(1, model.horizon + 1):
            current = {s: 0.0 for s in model.states}
            table = {}
            for state, available in rows.items():
                q = [goal.rewards[i] + model.discount * math.fsum(p * previous[target] for target, p in row.next_states.items()) for i, row in available]
                probabilities = softmax([model.rationality * x for x in q])
                table[state] = {row.action: {"q": value, "probability": probability}
                                for (_, row), value, probability in zip(available, q, probabilities)}
                current[state] = max(q)
            horizons[horizon] = table
            previous = current
        result[goal.id] = horizons
    return result


def infer(model: Define, request: Infer):
    if not request.owner_confirmed_observations:
        raise ValueError("Observations must be explicitly confirmed by their owner")
    if request.next_state not in model.states or request.next_step >= model.horizon:
        raise ValueError("Unknown next state or exhausted planning horizon")
    by_episode = defaultdict(list)
    seen = set()
    spans = set()
    for observation in request.observations:
        key = (observation.episode_id, observation.step)
        span = sha(observation.evidence.model_dump(mode="json"))
        if key in seen or span in spans or observation.step >= model.horizon:
            raise ValueError("Repeated observation, evidence span or exhausted horizon")
        seen.add(key); spans.add(span); by_episode[observation.episode_id].append(observation)
    if len(by_episode) > 16:
        raise ValueError("Episode limit exceeded")
    transitions = {(t.state, t.action): t.next_states for t in model.transitions}
    for observations in by_episode.values():
        ordered = sorted(observations, key=lambda x: x.step)
        if [x.step for x in ordered] != list(range(len(ordered))):
            raise ValueError("Each observed episode must be a contiguous prefix from step zero")
        for a, b in zip(ordered, ordered[1:]):
            if b.observed_at <= a.observed_at or transitions.get((a.state, a.action), {}).get(b.state, 0) <= 0:
                raise ValueError("Episode chronology or transition is inconsistent with the model")
    tables = policies(model)
    log_weights = [math.log(g.prior) if g.prior > 0 else -math.inf for g in model.goals]
    trace = []
    for observation in request.observations:
        likelihoods = []
        for index, goal in enumerate(model.goals):
            available = tables[goal.id][model.horizon - observation.step].get(observation.state, {})
            if observation.action not in available:
                raise ValueError("Observation contains an unavailable action")
            # Use log-softmax directly; tiny likelihoods must not underflow to a false impossibility.
            q = [model.rationality * v["q"] for v in available.values()]
            chosen_q = model.rationality * available[observation.action]["q"]
            maximum = max(q)
            log_probability = chosen_q - maximum - math.log(math.fsum(math.exp(x - maximum) for x in q))
            log_weights[index] += log_probability
            likelihoods.append({"goal": goal.id, "log_likelihood": log_probability})
        trace.append({"episode_id": str(observation.episode_id), "step": observation.step,
                      "state": observation.state, "action": observation.action, "likelihoods": likelihoods})
    finite = [x for x in log_weights if math.isfinite(x)]
    maximum = max(finite)
    weights = [math.exp(x - maximum) if math.isfinite(x) else 0.0 for x in log_weights]
    total = math.fsum(weights); posterior = [x / total for x in weights]
    next_horizon = model.horizon - request.next_step
    available = tables[model.goals[0].id][next_horizon].get(request.next_state, {})
    alternatives = [{"action": action, "posterior_expected_q": math.fsum(p * tables[g.id][next_horizon][request.next_state][action]["q"] for g, p in zip(model.goals, posterior))}
                    for action in available]
    alternatives.sort(key=lambda x: (-x["posterior_expected_q"], x["action"]))
    return {"method": VERSION, "posterior": [{"goal": g.id, "probability": p} for g, p in zip(model.goals, posterior)],
            "entropy_bits": -math.fsum(p * math.log2(p) for p in posterior if p > 0),
            "observation_trace": trace, "next_action_values": alternatives,
            "scope": "conditional_on_declared_goals_rewards_transition_model_and_choice_noise",
            "true_personal_intent_established": False, "autonomous_action_authorized": False}


async def load_model(sources, identifier, expected):
    record = await sources.get(identifier, "goal.model")
    value = record["payload"]
    model = Define.model_validate(value["definition"])
    if sha(model.model_dump(mode="json")) != expected or value["model_sha256"] != expected:
        raise ValueError("Goal model digest mismatch")
    bindings = [await sources.quote(q) for q in model.source_quotes]
    if bindings != value["source_bindings"]:
        raise ValueError("Goal model source bindings changed")
    return model


async def checked_inference(sources, identifier):
    record = await sources.get(identifier, "goal.inference")
    value = record["payload"]
    request = Infer.model_validate(value["request"])
    model = await load_model(sources, request.model_id, request.model_sha256)
    bindings = [await sources.quote(x.evidence) for x in request.observations]
    replay = infer(model, request)
    if sha(replay) != sha(value["result"]) or bindings != value["observation_bindings"]:
        raise ValueError("Goal inference replay mismatch")
    return value, model


async def perform(ctx, operation, payload):
    request = OPERATIONS[operation].model_validate(payload)
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    if isinstance(request, Define):
        bindings = [await sources.quote(q) for q in request.source_quotes]
        value = {"definition": request.model_dump(mode="json"), "source_bindings": bindings,
                 "model_sha256": sha(request.model_dump(mode="json")), "method": VERSION}
        kind = "goal.model"; parents = list({q.source_id for q in request.source_quotes})
    elif isinstance(request, Infer):
        model = await load_model(sources, request.model_id, request.model_sha256)
        if any(x.observed_at > datetime.now(timezone.utc) for x in request.observations):
            raise ValueError("A recorded action cannot be in the future")
        bindings = [await sources.quote(x.evidence) for x in request.observations]
        result = infer(model, request)
        value = {"request": request.model_dump(mode="json"), "observation_bindings": bindings, "result": result}
        kind = "goal.inference"; parents = [request.model_id, *{x.evidence.source_id for x in request.observations}]
    else:
        value, model = await checked_inference(sources, request.inference_id)
        if not request.owner_confirmed or request.selected_goal not in {g.id for g in model.goals} or sha(value) != request.inference_sha256:
            raise ValueError("Owner confirmation must bind an existing hypothesis and exact inference")
        value = {"approval": request.model_dump(mode="json"), "status": "owner_confirmed_goal_hypothesis",
                 "authority": "owner_assertion", "autonomous_action_authorized": False}
        kind = "goal.confirmed"; parents = [request.inference_id]
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, value, parents)
    return {"record_id": str(identifier), "payload_sha256": sha(value), **value}


async def analysis_context(ctx, identifier):
    await ctx.require_consent("memory")
    sources = Sources(ctx)
    value, model = await checked_inference(sources, identifier)
    await sources.revalidate()
    return {"citation": f"[Record:{identifier}:goal]", "kind": "goal.inference", "result": value["result"],
            "assumptions": model.modeling_assumptions, "model": model.model_dump(mode="json"), "request": value["request"],
            "source_bindings": [await sources.quote(q) for q in model.source_quotes]+value["observation_bindings"],
            "scope": "Conditional hypothesis distribution; no claim of a person's hidden intent"}
