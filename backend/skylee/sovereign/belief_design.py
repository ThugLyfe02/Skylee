"""Finite declared-belief computation; no inferred personality or hidden action.

Bayes updates and utilities use bounded rational arithmetic. Signal optimization
enumerates an explicitly requested probability grid, not all possible channels.
"""
from __future__ import annotations

import asyncio
from fractions import Fraction
from functools import lru_cache
from itertools import product
import math
import re
import time
from uuid import UUID

from pydantic import Field, StrictBool, StrictInt, model_validator

from .documents import Request, canonical
from .frontier_common import Quote, Sources, sha

IDENT = r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$"
SHA = r"^[0-9a-f]{64}$"
NUMBER = re.compile(r"^[+-]?(?:\d+(?:\.\d+)?|\d+/\d+)$")
VERSION = "declared-finite-belief-v1"
SCOPE = {"authority": "conditional_on_owner_approved_finite_model",
         "real_world_probabilities_verified": False, "hidden_personality_inference": False,
         "guaranteed_persuasion": False, "external_actions_taken": False}


def bounded(value: Fraction) -> Fraction:
    if max(value.numerator.bit_length(), value.denominator.bit_length()) > 2048:
        raise ValueError("Decision arithmetic exceeds the 2048-bit bound")
    return value


def number(value: str, *, probability=False, nonnegative=False) -> Fraction:
    if not isinstance(value, str) or len(value) > 80 or not NUMBER.fullmatch(value):
        raise ValueError("Numbers must be bounded integer, decimal or rational strings")
    try:
        result = bounded(Fraction(value))
    except (ValueError, ZeroDivisionError):
        raise ValueError("Invalid rational number") from None
    if abs(result) > 10**9 or ((probability or nonnegative) and result < 0) or (probability and result > 1):
        raise ValueError("Number exceeds the declared value/probability bounds")
    return result


def exact(value: Fraction) -> str:
    value = bounded(value)
    return str(value.numerator) if value.denominator == 1 else f"{value.numerator}/{value.denominator}"


def total(values) -> Fraction:
    result = Fraction(0)
    for value in values:
        result = bounded(result + value)
    return result


def distribution(values: dict[str, str], names: list[str]) -> dict[str, Fraction]:
    if set(values) != set(names):
        raise ValueError("A distribution must name exactly the declared finite domain")
    parsed = {key: number(values[key], probability=True) for key in names}
    if total(parsed.values()) != 1:
        raise ValueError("Probabilities must sum exactly to one")
    return parsed


def encoded(values: dict[str, Fraction]) -> dict[str, str]:
    return {key: exact(value) for key, value in values.items()}


class Budget:
    def __init__(self, maximum=500_000, seconds=10):
        self.maximum, self.used = maximum, 0
        self.deadline = time.monotonic() + seconds

    def tick(self, count=1):
        self.used += count
        if self.used > self.maximum or time.monotonic() > self.deadline:
            raise ValueError("Finite decision computation exhausted its operation/time budget")


class Approval(Request):
    sources: list[Quote] = Field(min_length=1, max_length=16)
    assumptions: list[str] = Field(min_length=1, max_length=16)
    owner_approved: StrictBool
    review_note: str = Field(min_length=12, max_length=2000)

    @model_validator(mode="after")
    def explicit(self):
        if not self.owner_approved or not self.review_note.strip():
            raise ValueError("An explicit owner review is required")
        if any(not x.strip() or len(x) > 2000 for x in self.assumptions):
            raise ValueError("Assumptions must be nonempty and bounded")
        return self


async def bind_approval(sources: Sources, approval: Approval) -> list[dict]:
    return [await sources.quote(item) for item in approval.sources]


def parents(approval: Approval) -> list[UUID]:
    return sorted({item.source_id for item in approval.sources}, key=str)


def approval_payload(request: Approval, bindings: list[dict], *, version: str, authority: str) -> dict:
    return {"version": version, "request": request.model_dump(mode="json"),
            "source_bindings": bindings, "authority": authority,
            "source_truth_verified": False}


async def save_record(ctx, kind, payload, dependencies):
    # Leave room for authenticated-envelope expansion under the shared Reader's
    # 512-KiB admission cap. Large mandatory computations fail, never truncate.
    if len(canonical(payload)) > 256 * 1024:
        raise ValueError("Checked decision record exceeds the 256-KiB replayable payload budget")
    return await ctx.store.create(kind, payload, parents=list(dict.fromkeys(dependencies)))


async def read_approved(sources: Sources, identifier, kind, request_type, version, expected=None):
    record = await sources.get(identifier, kind)
    payload = record["payload"]
    if payload.get("version") != version or expected is not None and sha(payload) != expected:
        raise ValueError("Approved model version or exact digest changed")
    request = request_type.model_validate(payload["request"])
    bindings = await bind_approval(sources, request)
    if bindings != payload.get("source_bindings"):
        raise ValueError("Approved model source bindings changed")
    return request, payload


class BeliefModel(Request):
    title: str = Field(min_length=1, max_length=200)
    states: list[str] = Field(min_length=2, max_length=8)
    actions: list[str] = Field(min_length=1, max_length=5)
    observations: list[str] = Field(min_length=1, max_length=5)
    prior: dict[str, str]
    transition: dict[str, dict[str, dict[str, str]]]
    observation: dict[str, dict[str, dict[str, str]]]
    receiver_utility: dict[str, dict[str, str]]
    sender_utility: dict[str, dict[str, str]]
    utility_unit: str = Field(min_length=1, max_length=100)
    discount: str = Field(default="1", max_length=80)

    @model_validator(mode="after")
    def finite(self):
        for names in (self.states, self.actions, self.observations):
            if len(set(names)) != len(names) or any(not re.fullmatch(IDENT, name) for name in names):
                raise ValueError("Finite-domain labels must be distinct bounded identifiers")
        distribution(self.prior, self.states)
        number(self.discount, probability=True)
        for table in (self.transition, self.observation, self.receiver_utility, self.sender_utility):
            if set(table) != set(self.actions):
                raise ValueError("Every table must name exactly the action domain")
            if any(set(table[action]) != set(self.states) for action in self.actions):
                raise ValueError("Every action table must name exactly the state domain")
        for action in self.actions:
            for state in self.states:
                distribution(self.transition[action][state], self.states)
                distribution(self.observation[action][state], self.observations)
                number(self.receiver_utility[action][state])
                number(self.sender_utility[action][state])
        return self


class Define(Approval):
    model: BeliefModel


class Selected(Request):
    model_id: UUID
    model_sha256: str = Field(pattern=SHA)
    prior: dict[str, str] | None = Field(default=None, max_length=8)


class Update(Selected):
    action: str = Field(pattern=IDENT)
    observation: str = Field(pattern=IDENT)
    observation_confirmed: StrictBool
    observation_evidence: Quote

    @model_validator(mode="after")
    def confirmed(self):
        if not self.observation_confirmed:
            raise ValueError("Observation requires explicit owner confirmation")
        return self


class Plan(Selected):
    horizon: StrictInt = Field(default=2, ge=1, le=4)


class Design(Selected):
    signals: list[str] = Field(min_length=2, max_length=3)
    grid_denominator: StrictInt = Field(default=4, ge=1, le=16)
    honest_disclosure_confirmed: StrictBool
    receiver_model_disclosed: StrictBool

    @model_validator(mode="after")
    def disclosure(self):
        if not self.honest_disclosure_confirmed or not self.receiver_model_disclosed:
            raise ValueError("Information design requires disclosed receiver assumptions and truthful signal reporting")
        if len(set(self.signals)) != len(self.signals) or any(not re.fullmatch(IDENT, s) for s in self.signals):
            raise ValueError("Signal labels must be distinct identifiers")
        return self


OPERATIONS = {"belief.define": Define, "belief.update": Update,
              "belief.plan": Plan, "belief.design": Design}
CONSENTS = {name: "simulation" for name in OPERATIONS}


def prior_for(model: BeliefModel, selected: Selected) -> dict[str, Fraction]:
    return distribution(selected.prior if selected.prior is not None else model.prior, model.states)


def posterior(model, prior, action, observation, budget=None):
    if action not in model.actions or observation not in model.observations:
        raise ValueError("Action or observation is outside the declared domain")
    if budget:
        budget.tick(len(model.states) ** 2 + len(model.states))
    predicted = {end: total(bounded(prior[start] * number(model.transition[action][start][end], probability=True))
                            for start in model.states) for end in model.states}
    joint = {state: bounded(predicted[state] * number(model.observation[action][state][observation], probability=True))
             for state in model.states}
    likelihood = total(joint.values())
    return predicted, likelihood, ({state: bounded(value / likelihood) for state, value in joint.items()} if likelihood else None)


def utility(model, prior, action, table="receiver_utility"):
    values = getattr(model, table)
    return total(bounded(prior[state] * number(values[action][state])) for state in model.states)


def best_action(model, prior):
    scores = {action: utility(model, prior, action) for action in sorted(model.actions)}
    action = max(scores, key=scores.get)
    return action, scores[action], scores


def update_result(model, request):
    prior = prior_for(model, request)
    predicted, likelihood, updated = posterior(model, prior, request.action, request.observation)
    if updated is None:
        raise ValueError("Observed event has zero probability under this model; no posterior exists")
    return {"version": "finite-belief-update-v1", "prior": encoded(prior),
            "predicted": encoded(predicted), "observation_probability": exact(likelihood),
            "posterior": encoded(updated), "scope": SCOPE}


def plan_result(model, request):
    budget, discount = Budget(150_000), number(model.discount, probability=True)
    states = model.states

    @lru_cache(maxsize=10000)
    def value(belief, horizon):
        budget.tick()
        prior = dict(zip(states, belief, strict=True))
        scores, branches = {}, {}
        for action in sorted(model.actions):
            reward = utility(model, prior, action)
            rows = []
            if horizon > 1:
                for observation in sorted(model.observations):
                    _, probability, updated = posterior(model, prior, action, observation, budget)
                    if not probability:
                        continue
                    continuation, chosen, _, _ = value(tuple(updated[s] for s in states), horizon-1)
                    reward = bounded(reward + bounded(discount * probability * continuation))
                    rows.append({"observation": observation, "probability": exact(probability),
                                 "posterior": encoded(updated), "next_action": chosen,
                                 "remaining_value": exact(continuation)})
            scores[action], branches[action] = reward, rows
        selected = max(scores, key=scores.get)
        return scores[selected], selected, scores, branches

    prior = prior_for(model, request)
    expected, selected, scores, branches = value(tuple(prior[s] for s in states), request.horizon)
    return {"version": "finite-belief-plan-v1", "prior": encoded(prior), "horizon": request.horizon,
            "chosen_action": selected, "expected_discounted_utility": exact(expected),
            "root_action_values": encoded(scores), "root_observation_branches": branches,
            "tie_rule": "lexicographically first maximizing action", "enumerated_belief_nodes": value.cache_info().misses,
            "bounded_operations": budget.used, "policy_scope": "optimal finite-horizon action at this declared prior",
            "reward_timing": "utility of current state/action, then transition, then observation",
            "scope": SCOPE}


def compositions(n, k):
    if k == 1:
        yield (n,)
    else:
        for first in range(n+1):
            for rest in compositions(n-first, k-1):
                yield (first, *rest)


def verify_signal(model, prior, signals, kernel):
    rows = {state: distribution(kernel[state], signals) for state in model.states}
    receiver, sender, recovered = Fraction(0), Fraction(0), {s: Fraction(0) for s in model.states}
    outcomes = []
    for signal in signals:
        joint = {state: bounded(prior[state] * rows[state][signal]) for state in model.states}
        probability = total(joint.values())
        if not probability:
            outcomes.append({"signal": signal, "probability": "0", "posterior": None, "action": None})
            continue
        post = {state: bounded(value/probability) for state, value in joint.items()}
        action, payoff, all_payoffs = best_action(model, post)
        margins = {other: exact(bounded(payoff-value)) for other, value in all_payoffs.items()}
        if any(Fraction(v) < 0 for v in margins.values()):
            raise ValueError("Signal violates receiver obedience")
        sender_payoff = utility(model, post, action, "sender_utility")
        receiver = bounded(receiver + probability*payoff)
        sender = bounded(sender + probability*sender_payoff)
        for state in model.states:
            recovered[state] = bounded(recovered[state] + probability*post[state])
        outcomes.append({"signal": signal, "probability": exact(probability), "posterior": encoded(post),
                         "action": action, "receiver_obedience_margins": margins,
                         "receiver_utility": exact(payoff), "sender_utility": exact(sender_payoff)})
    if recovered != prior:
        raise ValueError("Signal policy failed exact Bayes plausibility")
    return sender, receiver, outcomes


def design_result(model, request):
    count = math.comb(request.grid_denominator+len(request.signals)-1, len(request.signals)-1) ** len(model.states)
    if count > 20_000:
        raise ValueError("Signal grid exceeds 20000 complete policies; reduce states, signals or denominator")
    budget, prior, best, best_rows = Budget(500_000), prior_for(model, request), None, None
    options = list(compositions(request.grid_denominator, len(request.signals)))
    for candidate in product(options, repeat=len(model.states)):
        budget.tick(len(model.states)*len(model.actions)*len(request.signals))
        kernel = {state: {signal: exact(Fraction(candidate[i][j], request.grid_denominator))
                          for j, signal in enumerate(request.signals)} for i, state in enumerate(model.states)}
        sender, receiver, rows = verify_signal(model, prior, request.signals, kernel)
        if best is None or sender > best[0]:
            best, best_rows = (sender, receiver, kernel), rows
    # A separate reconstruction verifies the exported winner, not merely an optimizer score.
    sender, receiver, replay = verify_signal(model, prior, request.signals, best[2])
    if (sender, receiver, replay) != (best[0], best[1], best_rows):
        raise ValueError("Signal winner failed independent feasibility reconstruction")
    baseline_action, baseline_receiver, _ = best_action(model, prior)
    return {"version": "finite-grid-information-design-v1", "prior": encoded(prior),
            "signal_kernel": best[2], "signal_outcomes": best_rows,
            "sender_expected_utility": exact(sender), "receiver_expected_utility": exact(receiver),
            "uninformative_baseline": {"action": baseline_action, "receiver_utility": exact(baseline_receiver),
                                       "sender_utility": exact(utility(model, prior, baseline_action, "sender_utility"))},
            "policies_enumerated": count, "grid_denominator": request.grid_denominator,
            "exact_grid_optimum": True, "continuous_channel_optimum_proven": False,
            "bayes_plausibility_verified": True, "receiver_obedience_verified": True,
            "tie_rule": "lexicographic receiver action; first enumerated maximizing signal kernel",
            "disclosure": "receiver assumptions and full selected signal kernel disclosed; realized signals must be reported honestly",
            "scope": SCOPE}


COMPUTATIONS = {"belief.update": update_result, "belief.plan": plan_result, "belief.design": design_result}
KINDS = {"belief.update": "belief.posterior", "belief.plan": "belief.plan", "belief.design": "belief.design"}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown belief operation")
    await ctx.require_consent("simulation")
    request, sources = OPERATIONS[operation].model_validate(payload), Sources(ctx)
    if isinstance(request, Define):
        bindings = await bind_approval(sources, request)
        result = approval_payload(request, bindings, version=VERSION, authority="owner_approved_declared_belief_model")
        kind, dependencies = "belief.model", parents(request)
    else:
        approved, _ = await read_approved(sources, request.model_id, "belief.model", Define, VERSION, request.model_sha256)
        bindings = await bind_approval(sources, approved)
        dependencies = [request.model_id]
        if isinstance(request, Update):
            bindings.append(await sources.quote(request.observation_evidence))
            dependencies.append(request.observation_evidence.source_id)
        computation = await asyncio.to_thread(COMPUTATIONS[operation], approved.model, request)
        result = {"version": "checked-belief-result-v1", "operation": operation,
                  "request": request.model_dump(mode="json"), "result": computation, "source_bindings": bindings}
        kind = KINDS[operation]
    await sources.revalidate()
    rid = await save_record(ctx, kind, result, dependencies)
    return {"record_id": str(rid), "payload_sha256": sha(result), **result}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("simulation")
    sources = Sources(ctx)
    record = await sources.get(record_id)
    saved = record["payload"]
    operation = saved.get("operation")
    if operation not in COMPUTATIONS or record["kind"] != KINDS[operation] or saved.get("version") != "checked-belief-result-v1":
        raise ValueError("Only a checked belief computation is eligible")
    request = OPERATIONS[operation].model_validate(saved["request"])
    approved, _ = await read_approved(sources, request.model_id, "belief.model", Define, VERSION, request.model_sha256)
    bindings = await bind_approval(sources, approved)
    if isinstance(request, Update):
        bindings.append(await sources.quote(request.observation_evidence))
    replay = await asyncio.to_thread(COMPUTATIONS[operation], approved.model, request)
    if replay != saved["result"] or bindings != saved["source_bindings"]:
        raise ValueError("Stored belief computation did not replay exactly")
    await sources.revalidate()
    return {"record_id": str(record_id), "version": saved["version"], "model": approved.model.model_dump(mode="json"),
            "assumptions": approved.assumptions, "request": saved["request"], "result": replay,
            "source_bindings": bindings, "scope": SCOPE, "deterministic_replay_verified": True}
