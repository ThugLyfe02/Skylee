"""Exact finite VCG, enumerated incentive checks and symbolic escrow states.

No bids are transmitted, money held, contracts deployed or universal real-world
strategy-proofness inferred from a finite declared type grid.
"""
from __future__ import annotations

import asyncio
from fractions import Fraction
from itertools import product
import math
import re

from pydantic import Field, StrictInt, model_validator

from .documents import Request
from .frontier_common import Sources, sha
from .belief_design import (Approval, Budget, IDENT, approval_payload, bind_approval,
                            bounded, exact, number, parents, save_record, total)

SCOPE = {"authority": "exact_declared_finite_quasilinear_mechanism",
         "private_values_verified": False, "collusion_resistance_proven": False,
         "budget_constraints_modelled": False, "universal_strategy_proofness_claimed": False,
         "auction_executed": False, "funds_held": False, "blockchain_deployed": False,
         "encrypted_bids_or_fhe_used": False}


class Bundle(Request):
    items: list[str] = Field(min_length=1, max_length=6)
    value: str = Field(max_length=80)

    @model_validator(mode="after")
    def valid(self):
        if len(set(self.items)) != len(self.items) or any(not re.fullmatch(IDENT, value) for value in self.items):
            raise ValueError("A bundle needs distinct bounded item identifiers")
        number(self.value, nonnegative=True)
        return self


class Bidder(Request):
    id: str = Field(pattern=IDENT)
    bids: list[Bundle] = Field(min_length=1, max_length=16)

    @model_validator(mode="after")
    def bundles(self):
        if len({tuple(sorted(b.items)) for b in self.bids}) != len(self.bids):
            raise ValueError("A bidder cannot submit duplicate bundles")
        return self


class VCG(Approval):
    items: list[str] = Field(min_length=1, max_length=6)
    bidders: list[Bidder] = Field(min_length=1, max_length=6)
    utility_unit: str = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def domain(self):
        validate_domain(self.items, self.bidders)
        return self


class Type(Request):
    id: str = Field(pattern=IDENT)
    bids: list[Bundle] = Field(min_length=1, max_length=8)


class TypeDomain(Request):
    bidder_id: str = Field(pattern=IDENT)
    types: list[Type] = Field(min_length=1, max_length=6)

    @model_validator(mode="after")
    def distinct(self):
        if len({t.id for t in self.types}) != len(self.types):
            raise ValueError("Declared type identifiers must be distinct")
        for item in self.types:
            Bidder(id=self.bidder_id, bids=item.bids)
        return self


class Incentives(Approval):
    items: list[str] = Field(min_length=1, max_length=6)
    domains: list[TypeDomain] = Field(min_length=1, max_length=5)
    utility_unit: str = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def finite(self):
        if len({d.bidder_id for d in self.domains}) != len(self.domains):
            raise ValueError("Type domains require distinct bidders")
        for combination in self.domains:
            for kind in combination.types:
                validate_domain(self.items, [Bidder(id=combination.bidder_id, bids=kind.bids)])
        if math.prod(len(d.types) for d in self.domains) > 512:
            raise ValueError("Incentive checks are limited to 512 complete report profiles")
        return self


class Escrow(Approval):
    buyer: str = Field(pattern=IDENT)
    seller: str = Field(pattern=IDENT)
    arbitrator: str = Field(pattern=IDENT)
    amount: str = Field(max_length=80)
    utility_unit: str = Field(min_length=1, max_length=100)
    funding_deadline_step: StrictInt = Field(ge=1, le=10)
    delivery_deadline_step: StrictInt = Field(ge=2, le=11)
    acceptance_deadline_step: StrictInt = Field(ge=3, le=12)
    arbitration_seller_fraction: str = Field(max_length=80)

    @model_validator(mode="after")
    def valid(self):
        if len({self.buyer, self.seller, self.arbitrator}) != 3 or number(self.amount, nonnegative=True) <= 0:
            raise ValueError("Escrow needs three distinct declared actors and a positive amount")
        if not self.funding_deadline_step < self.delivery_deadline_step < self.acceptance_deadline_step:
            raise ValueError("Symbolic funding, delivery and acceptance deadlines must increase")
        number(self.arbitration_seller_fraction, probability=True)
        return self


OPERATIONS = {"mechanism.vcg": VCG, "mechanism.check_incentives": Incentives,
              "mechanism.escrow_spec": Escrow}
CONSENTS = {name: "simulation" for name in OPERATIONS}


def validate_domain(items, bidders):
    if len(set(items)) != len(items) or any(not re.fullmatch(IDENT, item) for item in items):
        raise ValueError("Items must be distinct bounded identifiers")
    if len({b.id for b in bidders}) != len(bidders):
        raise ValueError("Bidder identities must be distinct")
    if any(not set(bundle.items) <= set(items) for bidder in bidders for bundle in bidder.bids):
        raise ValueError("Every bundle must use declared items")


def allocate(bidders, budget, omit=None):
    selected = sorted((b for b in bidders if b.id != omit), key=lambda b: b.id)
    choices = [[None, *sorted(b.bids, key=lambda item: tuple(sorted(item.items)))] for b in selected]
    candidate_count = math.prod(len(row) for row in choices)
    if candidate_count > 50_000:
        raise ValueError("Allocation exceeds 50000 bundle combinations")
    best_welfare, best_allocation, examined, feasible = Fraction(-1), None, 0, 0
    for combination in product(*choices):
        budget.tick()
        examined += 1
        used, welfare, allocation, valid = set(), Fraction(0), {}, True
        for bidder, bundle in zip(selected, combination, strict=True):
            if bundle is None:
                allocation[bidder.id] = {"items": [], "reported_value": "0"}
                continue
            if used & set(bundle.items):
                valid = False
                break
            used.update(bundle.items)
            value = number(bundle.value)
            welfare = bounded(welfare+value)
            allocation[bidder.id] = {"items": sorted(bundle.items), "reported_value": exact(value)}
        if valid:
            feasible += 1
            if welfare > best_welfare:
                best_welfare, best_allocation = welfare, allocation
    return best_welfare, best_allocation, {"examined_combinations": examined, "feasible_combinations": feasible}


def vcg_profile(items, bidders, budget=None):
    validate_domain(items, bidders)
    budget = budget or Budget(500_000)
    welfare, allocation, enumeration = allocate(bidders, budget)
    payments, evidence = {}, {}
    for bidder in sorted(bidders, key=lambda b: b.id):
        without, counterfactual, counted = allocate(bidders, budget, omit=bidder.id)
        own = Fraction(allocation[bidder.id]["reported_value"])
        others_actual = bounded(welfare-own)
        payment = bounded(without-others_actual)
        if payment < 0 or payment > own:
            raise ValueError("VCG reconstruction violated no-positive-transfer/reported individual-rationality conditions")
        payments[bidder.id] = exact(payment)
        evidence[bidder.id] = {"welfare_without_bidder": exact(without),
                               "other_welfare_in_selected_allocation": exact(others_actual),
                               "without_bidder_allocation": counterfactual, "enumeration": counted}
    used = [item for row in allocation.values() for item in row["items"]]
    if len(used) != len(set(used)):
        raise ValueError("Allocation reconstruction found overlapping items")
    return {"version": "finite-xor-vcg-v1", "allocation": allocation, "payments": payments,
            "reported_social_welfare": exact(welfare), "revenue": exact(total(Fraction(v) for v in payments.values())),
            "pivot_evidence": evidence, "enumeration": enumeration,
            "allocation_rule": "maximize declared XOR bundle value; at most one bundle per bidder",
            "payment_rule": "Clarke pivot externality on other bidders",
            "tie_rule": "first feasible maximum in bidder-id/bundle-item lexicographic product; empty bundle first",
            "scope": SCOPE}


def incentive_result(request):
    domains = sorted(request.domains, key=lambda d: d.bidder_id)
    kinds = [sorted(domain.types, key=lambda t: t.id) for domain in domains]
    budget, cache, violations, comparisons, max_regret = Budget(500_000), {}, [], 0, Fraction(0)

    def outcome(profile):
        if profile not in cache:
            bidders = [Bidder(id=domain.bidder_id, bids=kinds[i][profile[i]].bids) for i, domain in enumerate(domains)]
            cache[profile] = vcg_profile(request.items, bidders, budget)
        return cache[profile]

    for truth in product(*(range(len(row)) for row in kinds)):
        truthful = outcome(truth)
        for index, domain in enumerate(domains):
            true_values = {tuple(sorted(bundle.items)): number(bundle.value) for bundle in kinds[index][truth[index]].bids}

            def net(result):
                bundle = tuple(result["allocation"][domain.bidder_id]["items"])
                return bounded(true_values.get(bundle, Fraction(0)) - Fraction(result["payments"][domain.bidder_id]))

            truthful_utility = net(truthful)
            for report in range(len(kinds[index])):
                if report == truth[index]:
                    continue
                budget.tick()
                comparisons += 1
                deviation = (*truth[:index], report, *truth[index+1:])
                alternative = outcome(deviation)
                gain = bounded(net(alternative)-truthful_utility)
                max_regret = max(max_regret, gain)
                if gain > 0 and len(violations) < 16:
                    violations.append({"true_profile": {d.bidder_id: kinds[i][truth[i]].id for i, d in enumerate(domains)},
                                       "deviating_bidder": domain.bidder_id, "misreport": kinds[index][report].id,
                                       "utility_gain": exact(gain), "truthful_outcome": truthful,
                                       "deviation_outcome": alternative})
    return {"version": "enumerated-vcg-incentive-check-v1", "report_profiles_evaluated": len(cache),
            "unilateral_deviations_checked": comparisons, "maximum_positive_regret": exact(max_regret),
            "no_profitable_deviation_on_declared_grid": max_regret == 0, "counterexamples": violations,
            "unreported_bundle_value": "0", "type_space_exhausted": True,
            "assumptions": ["Values are private, nonnegative and quasi-linear; participants can choose no allocation.",
                            "No budget caps, externalities, collusion, identity changes or participation costs are represented.",
                            "The check quantifies only over the supplied finite type/report profiles."],
            "scope": SCOPE}


def escrow_result(request):
    from .transition_systems import CheckOptions, FiniteModel, check_model
    amount, fraction = number(request.amount), number(request.arbitration_seller_fraction, probability=True)
    phases = ("created", "funded", "delivered", "disputed")
    terminal_balances = {"cancelled": (amount, Fraction(0), Fraction(0)),
                         "refunded": (amount, Fraction(0), Fraction(0)),
                         "released": (Fraction(0), amount, Fraction(0)),
                         "settled": (bounded(amount*(1-fraction)), bounded(amount*fraction), Fraction(0))}
    states, transitions, balances = [], [], {}
    deadline = request.acceptance_deadline_step
    for phase in phases:
        for step in range(deadline+1):
            state = f"{phase}_{step}"
            values = (amount, Fraction(0), Fraction(0)) if phase == "created" else (Fraction(0), Fraction(0), amount)
            balances[state] = {"buyer": exact(values[0]), "seller": exact(values[1]), "escrow": exact(values[2])}
            states.append({"id": state, "description": f"{phase}; abstract clock step {step}",
                           "facts": ["conserved", "held"] if phase != "created" else ["conserved"], "terminal": False})
    for name, values in terminal_balances.items():
        balances[name] = {"buyer": exact(values[0]), "seller": exact(values[1]), "escrow": exact(values[2])}
        states.append({"id": name, "description": f"Terminal symbolic {name}", "facts": ["conserved", "terminal"], "terminal": True})

    def edge(source, action, target):
        transitions.append({"id": f"e{len(transitions)}", "source": source, "action": action, "target": target,
                            "interpretation": "Authorized symbolic event; no real identity, clock, delivery or payment is verified"})

    for step in range(deadline+1):
        for phase in phases:
            if step < deadline:
                edge(f"{phase}_{step}", "clock.tick", f"{phase}_{step+1}")
        edge(f"created_{step}", "buyer.cancel", "cancelled")
        if step < request.funding_deadline_step:
            edge(f"created_{step}", "buyer.deposit", f"funded_{step}")
        else:
            edge(f"created_{step}", "clock.funding_expired", "cancelled")
        if step < request.delivery_deadline_step:
            edge(f"funded_{step}", "seller.deliver", f"delivered_{step}")
            edge(f"funded_{step}", "buyer.dispute", f"disputed_{step}")
        else:
            edge(f"funded_{step}", "clock.delivery_expired", "refunded")
        edge(f"delivered_{step}", "buyer.accept", "released")
        edge(f"delivered_{step}", "buyer.dispute", f"disputed_{step}")
        if step >= request.acceptance_deadline_step:
            edge(f"delivered_{step}", "clock.acceptance_expired", "released")
        edge(f"disputed_{step}", "arbitrator.resolve", "settled")
    for values in balances.values():
        if total(Fraction(value) for value in values.values()) != amount or any(Fraction(v) < 0 for v in values.values()):
            raise ValueError("Escrow symbolic balance conservation failed")
    model = FiniteModel.model_validate({"title": "Owner-reviewed symbolic escrow", "propositions": ["conserved", "held", "terminal"],
        "states": states, "initial_states": ["created_0"], "transitions": transitions,
        "invariants": [{"id": "conservation", "require_all": ["conserved"], "interpretation": "Exact state balance sum equals the initial amount"},
                       {"id": "terminal_no_custody", "when_all": ["terminal"], "forbid_any": ["held"],
                        "interpretation": "A terminal state has no remaining symbolic escrow balance"}]})
    checked = check_model(model, CheckOptions(horizon=deadline+5))
    if checked["counterexamples"] or not checked["reachable_safety_complete"]:
        raise ValueError("Generated escrow state model failed its complete reachable safety check")
    return {"version": "symbolic-escrow-specification-v1", "actors": {"buyer": request.buyer, "seller": request.seller,
            "arbitrator": request.arbitrator}, "amount": exact(amount), "unit": request.utility_unit,
            "transition_model": model.model_dump(mode="json"), "state_balances": balances, "check": checked,
            "symbolic_clock": "caller-defined integer steps; no wall-clock authority", "scope": SCOPE,
            "unresolved_disputes": "Arbitration requires an external authorized decision; progress/fairness is not proved."}


FUNCTIONS = {"mechanism.vcg": lambda r: vcg_profile(r.items, r.bidders),
             "mechanism.check_incentives": incentive_result, "mechanism.escrow_spec": escrow_result}
KINDS = {"mechanism.vcg": "mechanism.vcg", "mechanism.check_incentives": "mechanism.incentives",
         "mechanism.escrow_spec": "mechanism.escrow"}


async def perform(ctx, operation, payload):
    if operation not in OPERATIONS:
        raise ValueError("Unknown mechanism operation")
    await ctx.require_consent("simulation")
    request, sources = OPERATIONS[operation].model_validate(payload), Sources(ctx)
    bindings = await bind_approval(sources, request)
    result = approval_payload(request, bindings, version="checked-finite-mechanism-v1", authority=SCOPE["authority"])
    result.update(operation=operation, result=await asyncio.to_thread(FUNCTIONS[operation], request))
    await sources.revalidate()
    rid = await save_record(ctx, KINDS[operation], result, parents(request))
    return {"record_id": str(rid), "payload_sha256": sha(result), **result}


async def analysis_context(ctx, record_id):
    await ctx.require_consent("simulation")
    sources = Sources(ctx)
    record = await sources.get(record_id)
    saved = record["payload"]
    operation = saved.get("operation")
    if operation not in OPERATIONS or record["kind"] != KINDS[operation] or saved.get("version") != "checked-finite-mechanism-v1":
        raise ValueError("Only a checked mechanism result is eligible")
    request = OPERATIONS[operation].model_validate(saved["request"])
    bindings = await bind_approval(sources, request)
    replay = await asyncio.to_thread(FUNCTIONS[operation], request)
    if replay != saved["result"] or bindings != saved["source_bindings"]:
        raise ValueError("Mechanism result did not replay exactly")
    await sources.revalidate()
    return {"record_id": str(record_id), "request": saved["request"], "result": replay,
            "source_bindings": bindings, "scope": SCOPE, "deterministic_replay_verified": True}
