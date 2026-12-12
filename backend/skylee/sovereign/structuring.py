"""Finite, dated structuring alternatives under explicit reviewed assumptions.

The exact Pareto search covers the supplied discrete choices. It neither learns
statutes nor certifies tax residence, treaty access, substance or legal compliance.
"""
from __future__ import annotations

import asyncio
from datetime import date
from fractions import Fraction
from itertools import product
import math
from uuid import UUID

from pydantic import Field, StrictInt, model_validator

from .belief_design import (Approval, Budget, IDENT, SHA, approval_payload, bind_approval,
                            exact, number, parents, read_approved)
from .documents import Request
from .frontier_common import Sources, save_replay_record, sha

VERSION = "reviewed-dated-structuring-v1"
SCOPE = {"legal_or_tax_compliance_proven": False, "statutory_completeness_verified": False,
         "real_world_costs_verified": False, "external_entity_creation": False,
         "authority": "finite_owner_reviewed_configuration_model_only"}


class Option(Request):
    id: str = Field(pattern=IDENT)
    jurisdiction: str = Field(min_length=1, max_length=80)
    description: str = Field(min_length=4, max_length=600)
    annual_cost: str = Field(max_length=80)
    risk_units: StrictInt = Field(ge=0, le=1_000_000)
    substance_units: StrictInt = Field(ge=0, le=1_000_000)
    capabilities: list[str] = Field(default_factory=list, max_length=16)
    effective_from: date
    effective_until: date
    source_indices: list[StrictInt] = Field(min_length=1, max_length=16)

    @model_validator(mode="after")
    def valid(self):
        number(self.annual_cost, nonnegative=True)
        if self.effective_until < self.effective_from:
            raise ValueError("Option date interval is reversed")
        if len(set(self.capabilities)) != len(self.capabilities) or any(not c.strip() or len(c) > 80 for c in self.capabilities):
            raise ValueError("Capabilities must be distinct bounded labels")
        return self


class Role(Request):
    id: str = Field(pattern=IDENT)
    description: str = Field(min_length=4, max_length=400)
    options: list[str] = Field(min_length=1, max_length=8)
    requires_capabilities: list[str] = Field(default_factory=list, max_length=16)


class Flow(Request):
    id: str = Field(pattern=IDENT)
    source_role: str = Field(pattern=IDENT)
    target_role: str = Field(pattern=IDENT)
    commodity: str = Field(min_length=1, max_length=80)
    annual_amount: str = Field(max_length=80)
    source_indices: list[StrictInt] = Field(min_length=1, max_length=16)

    @model_validator(mode="after")
    def valid(self):
        number(self.annual_amount, nonnegative=True)
        if self.source_role == self.target_role:
            raise ValueError("A flow must connect distinct roles")
        return self


class FlowRule(Request):
    commodity: str = Field(min_length=1, max_length=80)
    source_option: str = Field(pattern=IDENT)
    target_option: str = Field(pattern=IDENT)
    cost_rate: str = Field(max_length=80)
    fixed_cost: str = Field(max_length=80)
    risk_units: StrictInt = Field(ge=0, le=1_000_000)
    effective_from: date
    effective_until: date
    source_indices: list[StrictInt] = Field(min_length=1, max_length=16)

    @model_validator(mode="after")
    def valid(self):
        number(self.cost_rate, nonnegative=True)
        number(self.fixed_cost, nonnegative=True)
        if self.effective_until < self.effective_from:
            raise ValueError("Flow rule date interval is reversed")
        return self


class Exclusion(Request):
    id: str = Field(pattern=IDENT)
    simultaneous_assignment: dict[str, str] = Field(min_length=1, max_length=8)
    explanation: str = Field(min_length=12, max_length=1000)
    source_indices: list[StrictInt] = Field(min_length=1, max_length=16)


class Define(Approval):
    title: str = Field(min_length=4, max_length=200)
    cost_unit: str = Field(min_length=1, max_length=80)
    risk_unit_interpretation: str = Field(min_length=12, max_length=500)
    substance_unit_interpretation: str = Field(min_length=12, max_length=500)
    source_review_on: date
    options: list[Option] = Field(min_length=1, max_length=24)
    roles: list[Role] = Field(min_length=1, max_length=8)
    flows: list[Flow] = Field(default_factory=list, max_length=24)
    flow_rules: list[FlowRule] = Field(default_factory=list, max_length=192)
    exclusions: list[Exclusion] = Field(default_factory=list, max_length=32)

    @model_validator(mode="after")
    def finite(self):
        options, roles = {o.id: o for o in self.options}, {r.id: r for r in self.roles}
        if len(options) != len(self.options) or len(roles) != len(self.roles):
            raise ValueError("Options and roles must have unique identifiers")
        if len({f.id for f in self.flows}) != len(self.flows) or len({e.id for e in self.exclusions}) != len(self.exclusions):
            raise ValueError("Flows and exclusions must have unique identifiers")
        for role in self.roles:
            if len(set(role.options)) != len(role.options) or not set(role.options) <= options.keys():
                raise ValueError("Role options must be distinct and declared")
            if len(set(role.requires_capabilities)) != len(role.requires_capabilities) or any(not c.strip() or len(c) > 80 for c in role.requires_capabilities):
                raise ValueError("Required capabilities must be distinct bounded labels")
        if math.prod(len(role.options) for role in self.roles) > 65_536:
            raise ValueError("Discrete configuration space exceeds 65,536 assignments")
        if any(f.source_role not in roles or f.target_role not in roles for f in self.flows):
            raise ValueError("Flow refers to an undeclared role")
        keys = [(r.commodity, r.source_option, r.target_option) for r in self.flow_rules]
        if len(set(keys)) != len(keys):
            raise ValueError("Exactly one dated rule per commodity/option pair is permitted")
        if any(r.source_option not in options or r.target_option not in options for r in self.flow_rules):
            raise ValueError("Flow rule refers to an undeclared option")
        for exclusion in self.exclusions:
            if any(role not in roles or option not in roles[role].options for role, option in exclusion.simultaneous_assignment.items()):
                raise ValueError("Exclusion must name eligible role options")
        for row in [*self.options, *self.flows, *self.flow_rules, *self.exclusions]:
            if len(set(row.source_indices)) != len(row.source_indices) or any(i < 0 or i >= len(self.sources) for i in row.source_indices):
                raise ValueError("Rule/source indices must be distinct and declared")
        return self


class Optimize(Request):
    model_id: UUID
    model_sha256: str = Field(pattern=SHA)
    as_of: date
    maximum_annual_cost: str | None = Field(default=None, max_length=80)
    maximum_risk_units: StrictInt | None = Field(default=None, ge=0, le=1_000_000_000)
    maximum_substance_units: StrictInt | None = Field(default=None, ge=0, le=1_000_000_000)

    @model_validator(mode="after")
    def finite(self):
        if self.maximum_annual_cost is not None:
            number(self.maximum_annual_cost, nonnegative=True)
        return self


OPERATIONS = {"structuring.define": Define, "structuring.optimize": Optimize}
CONSENTS = {name: "simulation" for name in OPERATIONS}


def optimize(model: Define, request: Optimize):
    options = {o.id: o for o in model.options}
    rules = {(r.commodity, r.source_option, r.target_option): r for r in model.flow_rules}
    cost_cap = number(request.maximum_annual_cost) if request.maximum_annual_cost is not None else None
    rejected = {key: 0 for key in ("dated_option_unavailable", "capability_missing", "excluded_combination", "dated_flow_rule_missing", "budget_cap")}
    budget, frontier, feasible, enumerated = Budget(4_000_000, seconds=15), [], 0, 0
    for values in product(*(r.options for r in model.roles)):
        budget.tick()
        enumerated += 1
        assignment = dict(zip((r.id for r in model.roles), values, strict=True))
        chosen = [options[v] for v in values]
        if any(not o.effective_from <= request.as_of <= o.effective_until for o in chosen):
            rejected["dated_option_unavailable"] += 1
            continue
        if any(not set(role.requires_capabilities) <= set(option.capabilities) for role, option in zip(model.roles, chosen, strict=True)):
            rejected["capability_missing"] += 1
            continue
        if any(all(assignment[role] == option for role, option in e.simultaneous_assignment.items()) for e in model.exclusions):
            rejected["excluded_combination"] += 1
            continue
        flow_costs, invalid = [], False
        cost = sum((number(o.annual_cost) for o in chosen), Fraction())
        risk, substance = sum(o.risk_units for o in chosen), sum(o.substance_units for o in chosen)
        for flow in model.flows:
            budget.tick()
            rule = rules.get((flow.commodity, assignment[flow.source_role], assignment[flow.target_role]))
            if rule is None or not rule.effective_from <= request.as_of <= rule.effective_until:
                invalid = True
                break
            amount = number(flow.annual_amount)*number(rule.cost_rate)+number(rule.fixed_cost)
            cost += amount
            risk += rule.risk_units
            flow_costs.append({"flow_id": flow.id, "amount": exact(amount), "source_indices": rule.source_indices})
        if invalid:
            rejected["dated_flow_rule_missing"] += 1
            continue
        if ((cost_cap is not None and cost > cost_cap)
            or request.maximum_risk_units is not None and risk > request.maximum_risk_units
            or request.maximum_substance_units is not None and substance > request.maximum_substance_units):
            rejected["budget_cap"] += 1
            continue
        feasible += 1
        score = (cost, risk, substance)
        budget.tick(len(frontier))
        if any(all(a <= b for a, b in zip(row[0], score, strict=True)) and row[0] != score for row in frontier):
            continue
        frontier = [row for row in frontier if not (all(a <= b for a, b in zip(score, row[0], strict=True)) and score != row[0])]
        frontier.append((score, {"assignment": assignment, "annual_cost": exact(cost), "risk_units": risk,
                                 "substance_units": substance, "flow_costs": flow_costs}))
        if len(frontier) > 256:
            raise ValueError("Pareto output exceeds 256 assignments; narrow choices or add reviewed caps")
    frontier.sort(key=lambda row: (*row[0], tuple(sorted(row[1]["assignment"].items()))))
    return {"status": "complete_declared_search" if feasible else "no_feasible_declared_configuration",
            "as_of": request.as_of.isoformat(), "cost_unit": model.cost_unit,
            "source_review_on": model.source_review_on.isoformat(), "source_dates_are_review_metadata": True,
            "risk_unit_interpretation": model.risk_unit_interpretation,
            "substance_unit_interpretation": model.substance_unit_interpretation,
            "objectives": ["minimize_annual_cost", "minimize_declared_risk_units", "minimize_substance_units"],
            "assignments_enumerated": enumerated, "feasible_assignments": feasible,
            "rejections_by_first_reason": rejected, "pareto_frontier": [row[1] for row in frontier],
            "missing_rules_mean_unknown_not_free_or_permitted": True, "scope": SCOPE}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown structuring operation")
    await ctx.require_consent("simulation")
    request, sources = OPERATIONS[operation].model_validate(payload), Sources(ctx)
    if isinstance(request, Define):
        result = approval_payload(request, await bind_approval(sources, request), version=VERSION,
                                  authority="owner_reviewed_dated_discrete_structuring_model")
        kind, dependencies = "structuring.model", parents(request)
    else:
        model, saved = await read_approved(sources, request.model_id, "structuring.model", Define, VERSION, request.model_sha256)
        result = {"version": "checked-structuring-result-v1", "request": request.model_dump(mode="json"),
                  "source_bindings": saved["source_bindings"], "result": await asyncio.to_thread(optimize, model, request)}
        kind, dependencies = "structuring.optimization", [request.model_id]
    await sources.revalidate()
    identifier = await save_replay_record(ctx, kind, result, dependencies)
    return {"record_id": str(identifier), "payload_sha256": sha(result), **result}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("simulation")
    sources = Sources(ctx)
    saved = (await sources.get(record_id, "structuring.optimization"))["payload"]
    if saved.get("version") != "checked-structuring-result-v1":
        raise ValueError("Unknown structuring result version")
    request = Optimize.model_validate(saved["request"])
    model, defined = await read_approved(sources, request.model_id, "structuring.model", Define, VERSION, request.model_sha256)
    replay = await asyncio.to_thread(optimize, model, request)
    if replay != saved["result"] or defined["source_bindings"] != saved["source_bindings"]:
        raise ValueError("Structuring optimization failed exact replay")
    await sources.revalidate()
    return {"record_id": str(record_id), "assumptions": model.assumptions,
            "result": replay, "source_bindings": defined["source_bindings"],
            "scope": SCOPE, "deterministic_replay_verified": True}
