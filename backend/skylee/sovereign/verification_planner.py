"""Exact, bounded verification planning over declared risks and resource costs.

This planner chooses review work, not answers, model calls or releases. A plan
never proves that its checks ran. All costs and priorities are declared inputs.
Coverage is union coverage: two actions aimed at the same claim cannot inflate
its value. Required claims and mandatory dependencies are never silently dropped.
"""
from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations
from typing import Annotated, Literal

from pydantic import Field, StrictBool, StrictInt, model_validator

from .documents import Request

Key = Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9_.-]{0,47}$")]
MAX_ACTIONS = 14
MAX_CLAIMS = 48
MAX_COST = 100_000


class Action(Request):
    key: Key
    kind: Literal["source_refresh", "independent_review", "conflict_resolution",
                  "dependency_review", "counterexample", "measurement"]
    covers: list[Key] = Field(min_length=1, max_length=MAX_CLAIMS)
    parents: list[Key] = Field(default_factory=list, max_length=MAX_ACTIONS)
    cost: StrictInt = Field(ge=1, le=MAX_COST)
    mandatory: StrictBool = False

    @model_validator(mode="after")
    def unique_edges(self):
        if len(set(self.covers)) != len(self.covers):
            raise ValueError("Duplicate coverage target")
        if len(set(self.parents)) != len(self.parents) or self.key in self.parents:
            raise ValueError("Duplicate or reflexive action dependency")
        return self


class PlanningInput(Request):
    budget: StrictInt = Field(ge=0, le=MAX_COST)
    actions: list[Action] = Field(default_factory=list, max_length=MAX_ACTIONS)

    @model_validator(mode="after")
    def unique_actions(self):
        if len({x.key for x in self.actions}) != len(self.actions):
            raise ValueError("Duplicate verification action")
        return self


@dataclass(frozen=True)
class Target:
    key: str
    priority: int
    required: bool


def topological_order(dependencies: dict[str, set[str]]) -> list[str]:
    """Deterministic Kahn traversal, rejecting dangling and cyclic edges."""
    known = set(dependencies)
    if any(not parents <= known or key in parents
           for key, parents in dependencies.items()):
        raise ValueError("Unknown or reflexive dependency")
    remaining = {key: set(parents) for key, parents in dependencies.items()}
    ordered = []
    while remaining:
        ready = sorted(key for key, parents in remaining.items() if not parents)
        if not ready:
            raise ValueError("Cyclic dependency graph")
        ordered.extend(ready)
        for key in ready:
            del remaining[key]
        for parents in remaining.values():
            parents.difference_update(ready)
    return ordered


def _closure(required, parents):
    result = set(required)
    stack = list(required)
    while stack:
        for parent in parents[stack.pop()]:
            if parent not in result:
                result.add(parent)
                stack.append(parent)
    return result


def _validate_targets(targets):
    targets = list(targets)
    if len(targets) > MAX_CLAIMS or len({x.key for x in targets}) != len(targets):
        raise ValueError("Invalid verification targets")
    for target in targets:
        if type(target.priority) is not int or not 1 <= target.priority <= 1000:
            raise ValueError("Invalid review priority")
        if type(target.required) is not bool:
            raise ValueError("Invalid required target flag")
    return {x.key: x for x in targets}


def _masks(actions, known, targets):
    if not set(targets) <= known:
        raise ValueError("Unknown unresolved target")
    keys = sorted(targets)
    indexes = {key: i for i, key in enumerate(keys)}
    coverage = []
    for action in actions:
        if not set(action.covers) <= known:
            raise ValueError("Action targets an unknown claim")
        coverage.append(sum(1 << indexes[key] for key in action.covers
                            if key in indexes))
    return keys, coverage


def choose(plan: PlanningInput, known_claims: set[str], unresolved: list[Target]):
    """Find the exact optimum among at most 2**14 dependency-closed subsets.

    Ordering: cover all required unresolved targets, maximize covered priority,
    minimize cost, minimize actions, lexicographic tie-break. If full coverage
    is impossible, report the best partial plan separately, never as feasible.
    """
    targets = _validate_targets(unresolved)
    actions = {a.key: a for a in plan.actions}
    parents = {key: set(action.parents) for key, action in actions.items()}
    order = topological_order(parents)
    ordered = [actions[key] for key in order]
    keys, coverage_masks = _masks(ordered, known_claims, targets)
    index = {key: i for i, key in enumerate(order)}
    target_weights = [targets[key].priority for key in keys]
    required_mask = sum(1 << i for i, key in enumerate(keys)
                        if targets[key].required)
    mandatory_keys = _closure({a.key for a in ordered if a.mandatory}, parents)
    mandatory_mask = sum(1 << index[key] for key in mandatory_keys)
    parent_masks = [sum(1 << index[key] for key in a.parents) for a in ordered]
    mandatory_cost = sum(actions[key].cost for key in mandatory_keys)
    if mandatory_cost > plan.budget:
        return _result(plan, order, mandatory_keys, keys, required_mask, None,
                       mandatory_cost, "mandatory_budget_exceeded")

    best = None
    best_partial = None
    evaluated = 0
    # Separate mandatory bits from optional bits; avoids repeated work.
    optional = [i for i in range(len(order)) if not mandatory_mask & (1 << i)]
    for count in range(len(optional) + 1):
        for extra in combinations(optional, count):
            mask = mandatory_mask | sum(1 << i for i in extra)
            cost = 0
            covered = 0
            selected = []
            for i, action in enumerate(ordered):
                if not mask & (1 << i):
                    continue
                if parent_masks[i] & mask != parent_masks[i]:
                    break
                cost += action.cost
                if cost > plan.budget:
                    break
                covered |= coverage_masks[i]
                selected.append(action.key)
            else:
                evaluated += 1
                priority = sum(weight for i, weight in enumerate(target_weights)
                               if covered & (1 << i))
                missing_required = (required_mask & ~covered).bit_count()
                # Preserve a deterministic optimal partial plan, if infeasible.
                rank = (missing_required, -priority, cost, len(selected),
                        tuple(sorted(selected)))
                candidate = (rank, selected, covered, cost, priority)
                if best_partial is None or rank < best_partial[0]:
                    best_partial = candidate
                if missing_required == 0 and (best is None or rank < best[0]):
                    best = candidate
    chosen = best if best is not None else best_partial
    result = _result(plan, order, mandatory_keys, keys, required_mask, chosen,
                     mandatory_cost, "feasible" if best is not None else "required_uncovered")
    result["feasible_subsets_examined"] = evaluated
    return result


def _result(plan, order, mandatory_keys, targets, required_mask, chosen,
            mandatory_cost, status):
    selected, coverage, cost, priority = ([], 0, 0, 0)
    if chosen is not None:
        _, selected, coverage, cost, priority = chosen
    uncovered = [key for i, key in enumerate(targets) if not coverage & (1 << i)]
    required_uncovered = [key for i, key in enumerate(targets)
                          if required_mask & (1 << i) and not coverage & (1 << i)]
    return {
        "version": "verification-plan-v1",
        "status": status,
        "feasible": status == "feasible",
        "budget": plan.budget,
        "mandatory_closure": [key for key in order if key in mandatory_keys],
        "mandatory_cost": mandatory_cost,
        "selected": selected,
        "selected_cost": cost,
        "remaining_budget": plan.budget - cost,
        "covered_priority": priority,
        "covered": [key for i, key in enumerate(targets) if coverage & (1 << i)],
        "uncovered": uncovered,
        "required_uncovered": required_uncovered,
        "checks_executed": False,
        "production_authority": False,
        "scope": "Exact bounded review planning over declared costs and risks.",
    }
