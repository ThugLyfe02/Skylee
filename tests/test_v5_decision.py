"""Independent finite oracles plus source/replay enforcement for V5 decisions.

Only owner/store/consent I/O is test-controlled. Mathematical procedures and
operation handlers run the production implementations; no providers are used.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import date
from fractions import Fraction
from itertools import product
import math
import random
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from skylee.sovereign import belief_design as b, interrogation as q, jurisdiction as j
from skylee.sovereign import mechanism_design as m, transition_systems as t
from skylee.sovereign.common import ConsentRequired
from skylee.sovereign.frontier_common import Quote, sha
from skylee.sovereign.store import RecordUnavailable
from test_v4_proof_causal import StoreFixture


class CheckedStore(StoreFixture):
    async def describe(self, rid, kind=None):
        result = await super().describe(rid, kind)
        result["content_hash"] = sha(self.records[UUID(str(rid))]["payload"])
        return result

    async def create(self, kind, payload, parents=None, metadata=None):
        if self.ctx.denied & self.ctx.scopes:
            raise ConsentRequired("Controlled fixture denied publication")
        return await super().create(kind, payload, parents, metadata)


def context():
    ctx = SimpleNamespace(owner=uuid4(), tenant=uuid4(), read_sources=set(), scopes=set(), denied=set())
    ctx.store = CheckedStore(ctx)

    async def require(scope):
        if scope in ctx.denied:
            raise ConsentRequired(scope)
        ctx.scopes.add(scope)
        return 1
    ctx.require_consent = require
    return ctx


def quote(ctx, text="These are explicitly declared synthetic assumptions for an executable test.", *, kind="public_source", owner=None, metadata=None):
    rid = ctx.store.add(kind, {"text": text}, owner=owner, metadata=metadata)
    return Quote(source_id=rid, pointer="/text", start=0, text=text, payload_sha256=sha({"text": text}))


def approval(binding):
    return {"sources": [binding.model_dump(mode="json")], "assumptions": ["Declared synthetic finite model; no empirical truth claim."],
            "owner_approved": True, "review_note": "I reviewed this exact explicit finite encoding."}


def belief_model():
    states, actions, observations = ["bad", "good"], ["accept", "reject"], ["negative", "positive"]
    return {"title": "Synthetic two-state decision", "states": states, "actions": actions, "observations": observations,
            "prior": {"bad": "7/10", "good": "3/10"},
            "transition": {a: {s: {v: "1" if s == v else "0" for v in states} for s in states} for a in actions},
            "observation": {a: {s: {"negative": "1/2", "positive": "1/2"} for s in states} for a in actions},
            "receiver_utility": {"accept": {"bad": "0", "good": "1"}, "reject": {"bad": "1", "good": "0"}},
            "sender_utility": {"accept": {"bad": "1", "good": "1"}, "reject": {"bad": "0", "good": "0"}},
            "utility_unit": "declared utility", "discount": "1"}


def selected(**extra):
    return {"model_id": str(uuid4()), "model_sha256": "0"*64, **extra}


def transition_model():
    return {"title": "Explicit synthetic process", "propositions": ["safe", "done"],
            "states": [{"id": "start", "description": "Initial state", "facts": ["safe"]},
                       {"id": "end", "description": "Completed state", "facts": ["safe", "done"], "terminal": True}],
            "initial_states": ["start"],
            "transitions": [{"id": "finish", "source": "start", "action": "finish", "target": "end", "interpretation": "Synthetic declared completion event"}],
            "invariants": [{"id": "safety", "require_all": ["safe"], "interpretation": "Synthetic state safety proposition"}]}


def rule_model():
    return {"title": "Historical synthetic rules", "jurisdiction": "synthetic-region", "coverage_start": "2020-01-01",
            "coverage_end": "2025-12-31", "source_review_date": "2025-01-01",
            "propositions": [{"key": "signed", "meaning": "A declared signed event", "closed_world": False},
                             {"key": "exception", "meaning": "A fully enumerated exception", "closed_world": True},
                             {"key": "eligible", "meaning": "Conclusion under supplied rules", "closed_world": False},
                             {"key": "unrelated", "meaning": "No rule supports this", "closed_world": False}],
            "rules": [{"id": "eligibility", "conditions": [{"key": "signed", "value": True},
                                                               {"key": "exception", "value": True, "absent": True}],
                       "conclusion": {"key": "eligible", "value": True}, "effective_from": "2020-01-01",
                       "source_indices": [0], "interpretation": "Owner-reviewed interpretation of this synthetic rule"}]}


def fact(binding, key="signed", value=True):
    return {"key": key, "value": value, "valid_from": "2020-01-01", "owner_confirmed": True,
            "evidence": binding.model_dump(mode="json")}


def independent_policy_value(model, tree, belief):
    """Sum trajectories under a fully enumerated policy tree (not Bellman search)."""
    action, children = tree
    immediate = sum((belief[s]*Fraction(model.receiver_utility[action][s]) for s in model.states), Fraction(0))
    if children is None:
        return immediate
    future = Fraction(0)
    for state in model.states:
        for end in model.states:
            for obs in model.observations:
                joint = belief[state]*Fraction(model.transition[action][state][end])*Fraction(model.observation[action][end][obs])
                if joint:
                    point_mass = {s: Fraction(s == end) for s in model.states}
                    future += joint*independent_policy_value(model, children[obs], point_mass)
    return immediate+Fraction(model.discount)*future


def all_policy_trees(actions, observations, horizon):
    if horizon == 1:
        return [(action, None) for action in actions]
    children = all_policy_trees(actions, observations, horizon-1)
    return [(action, dict(zip(observations, branch, strict=True))) for action in actions
            for branch in product(children, repeat=len(observations))]


def independent_item_assignment(items, bidders, omit=None):
    active = [bidder for bidder in bidders if bidder.id != omit]
    values = {bidder.id: {frozenset(bundle.items): Fraction(bundle.value) for bundle in bidder.bids} for bidder in active}
    best = Fraction(0)
    for owners in product([None, *(bidder.id for bidder in active)], repeat=len(items)):
        worth = sum((values[bidder.id].get(frozenset(item for item, owner in zip(items, owners, strict=True) if owner == bidder.id), Fraction(0))
                     for bidder in active), Fraction(0))
        best = max(best, worth)
    return best


def test_rational_admission_rejects_coercion_nonfinite_and_bad_probabilities():
    for value in (True, 1, 1.0, "NaN", "1e500", "1/0", "2**7", "1000000001"):
        with pytest.raises(ValueError):
            b.number(value)
    with pytest.raises(ValueError, match="sum exactly"):
        b.distribution({"a": "1/3", "b": "1/3"}, ["a", "b"])
    assert b.number("0.125") == Fraction(1, 8)
    with pytest.raises(ValueError, match="2048"):
        b.bounded(Fraction(1, 2**2049))


def test_bayes_update_has_transition_then_observation_and_exact_posterior():
    model = belief_model()
    model["prior"] = {"bad": "2/5", "good": "3/5"}
    model["transition"]["accept"] = {"bad": {"bad": "3/4", "good": "1/4"}, "good": {"bad": "1/4", "good": "3/4"}}
    model["observation"]["accept"] = {"bad": {"negative": "1/5", "positive": "4/5"}, "good": {"negative": "9/10", "positive": "1/10"}}
    request = b.Update(**selected(action="accept", observation="positive", observation_confirmed=True,
                                   observation_evidence=quote(context())))
    report = b.update_result(b.BeliefModel.model_validate(model), request)
    assert report["predicted"] == {"bad": "9/20", "good": "11/20"}
    assert report["observation_probability"] == "83/200"
    assert report["posterior"] == {"bad": "72/83", "good": "11/83"}


def test_zero_probability_update_refuses_invented_posterior():
    model = belief_model()
    model["observation"]["accept"] = {s: {"negative": "1", "positive": "0"} for s in model["states"]}
    request = b.Update(**selected(action="accept", observation="positive", observation_confirmed=True, observation_evidence=quote(context())))
    with pytest.raises(ValueError, match="zero probability"):
        b.update_result(b.BeliefModel.model_validate(model), request)


@pytest.mark.parametrize("seed", range(8))
def test_belief_planning_matches_independent_exhaustive_policy_trees(seed):
    rng, model = random.Random(seed), belief_model()
    for action in model["actions"]:
        for state in model["states"]:
            transition, observation = rng.randrange(5), rng.randrange(5)
            model["transition"][action][state] = {"bad": str(Fraction(transition, 4)), "good": str(Fraction(4-transition, 4))}
            model["observation"][action][state] = {"negative": str(Fraction(observation, 4)), "positive": str(Fraction(4-observation, 4))}
            model["receiver_utility"][action][state] = str(rng.randrange(-3, 5))
    model["discount"] = "3/4"
    parsed = b.BeliefModel.model_validate(model)
    prior = {s: Fraction(parsed.prior[s]) for s in parsed.states}
    oracle = max(independent_policy_value(parsed, tree, prior) for tree in all_policy_trees(parsed.actions, parsed.observations, 3))
    result = b.plan_result(parsed, b.Plan(**selected(horizon=3)))
    assert Fraction(result["expected_discounted_utility"]) == oracle
    assert not result["scope"]["guaranteed_persuasion"]


def test_information_design_known_exact_grid_solution_and_posterior_mixture():
    model = b.BeliefModel.model_validate(belief_model())
    request = b.Design(**selected(signals=["first", "second"], grid_denominator=7,
                                  honest_disclosure_confirmed=True, receiver_model_disclosed=True))
    result = b.design_result(model, request)
    assert result["policies_enumerated"] == 64
    assert result["sender_expected_utility"] == "3/5"
    assert result["receiver_expected_utility"] == "7/10"
    assert result["exact_grid_optimum"] and not result["continuous_channel_optimum_proven"]
    posterior_mean = {s: sum((Fraction(row["probability"])*Fraction(row["posterior"][s]) for row in result["signal_outcomes"] if row["posterior"]), Fraction(0)) for s in model.states}
    assert posterior_mean == {s: Fraction(model.prior[s]) for s in model.states}
    assert all(Fraction(margin) >= 0 for row in result["signal_outcomes"] if row["posterior"] for margin in row["receiver_obedience_margins"].values())


def test_information_design_refuses_infeasible_grid_and_hidden_disclosure():
    for flags in ({"honest_disclosure_confirmed": False, "receiver_model_disclosed": True},
                  {"honest_disclosure_confirmed": True, "receiver_model_disclosed": False}):
        with pytest.raises(ValidationError):
            b.Design(**selected(signals=["x", "y"], **flags))
    model = b.BeliefModel.model_validate(belief_model())
    request = b.Design(**selected(signals=["x", "y", "z"], grid_denominator=16,
                                  honest_disclosure_confirmed=True, receiver_model_disclosed=True))
    with pytest.raises(ValueError, match="20000"):
        b.design_result(model, request)


def question_request(binding, objective="information_gain"):
    return q.Rank(**selected(prior={"bad": "1/2", "good": "1/2"}, objective=objective, owner_confirmed=True,
        sources=[binding], questions=[
        {"id": "perfect", "text": "Observe the declared state?", "answers": ["no", "yes"], "cost": "2",
         "likelihood": {"bad": {"no": "1", "yes": "0"}, "good": {"no": "0", "yes": "1"}},
         "likelihood_assumption": "Declared perfect sensor in the synthetic model"},
        {"id": "uninformative", "text": "Observe an independent coin?", "answers": ["no", "yes"], "cost": "0",
         "likelihood": {"bad": {"no": "1/2", "yes": "1/2"}, "good": {"no": "1/2", "yes": "1/2"}},
         "likelihood_assumption": "Declared coin independent of the synthetic state"}]))


def test_information_gain_and_decision_value_choose_different_questions():
    model, request = b.BeliefModel.model_validate(belief_model()), question_request(quote(context()))
    gain = q.rank_questions(model, request)
    assert gain["selected_question"] == "perfect"
    perfect = gain["ranking"][0]
    assert float(perfect["expected_information_gain_nats_decimal"]) == pytest.approx(math.log(2), abs=1e-15)
    assert perfect["gross_value_of_information"] == "1/2"
    assert perfect["net_value_of_information"] == "-3/2"
    value = q.rank_questions(model, request.model_copy(update={"objective": "net_value_of_information"}))
    assert value["selected_question"] == "uninformative"
    assert value["ranking"][0]["expected_information_gain_nats_decimal"] == "0"
    assert not value["arithmetic"]["exact_transcendental_comparison_claimed"]


@pytest.mark.parametrize("seed", range(8))
def test_eig_matches_independent_entropy_difference(seed):
    rng = random.Random(seed)
    request = question_request(quote(context()))
    likelihood = {state: {"no": str(Fraction(n, 7)), "yes": str(Fraction(7-n, 7))} for state in ("bad", "good") for n in [rng.randrange(8)]}
    questions = [request.questions[0].model_copy(update={"likelihood": likelihood, "cost": "0"})]
    request = request.model_copy(update={"questions": questions})
    result = q.rank_questions(b.BeliefModel.model_validate(belief_model()), request)["ranking"][0]
    entropy = lambda row: -sum(p*math.log(p) for p in row if p)
    oracle = math.log(2)
    for answer in ("no", "yes"):
        joint = [Fraction(1, 2)*Fraction(likelihood[state][answer]) for state in ("bad", "good")]
        mass = sum(joint)
        if mass:
            oracle -= float(mass)*entropy([float(x/mass) for x in joint])
    assert float(result["expected_information_gain_nats_decimal"]) == pytest.approx(oracle, abs=1e-14)


@pytest.mark.parametrize("seed", range(12))
def test_exhaustive_state_check_matches_independent_path_enumeration(seed):
    rng = random.Random(seed)
    states = [{"id": f"s{i}", "description": "Synthetic oracle state", "facts": ["safe"] if rng.randrange(2) else []} for i in range(5)]
    edges = [{"id": f"e{i}_{a}", "source": f"s{i}", "action": f"a{a}", "target": f"s{rng.randrange(5)}",
              "interpretation": "Synthetic finite directed transition"} for i in range(5) for a in range(2)]
    model = t.FiniteModel.model_validate({"title": "Random finite oracle", "states": states, "initial_states": ["s0"],
        "propositions": ["safe"], "transitions": edges,
        "invariants": [{"id": "safe", "require_all": ["safe"], "interpretation": "Synthetic invariant used only for tests"}]})
    request = t.Check(**selected(horizon=4, max_counterexamples=16))
    result = t.check_model(model, request)
    visited, traversed, failures = set(), set(), set()
    lookup = {s.id: s for s in model.states}
    for choices in product(["a0", "a1"], repeat=4):
        current = "s0"
        visited.add(current)
        if "safe" not in lookup[current].facts:
            failures.add(current)
        for action in choices:
            edge = next(e for e in model.transitions if e.source == current and e.action == action)
            traversed.add(edge.id)
            current = edge.target
            visited.add(current)
            if "safe" not in lookup[current].facts:
                failures.add(current)
    assert set(result["states_visited"]) == visited
    assert set(result["edges_visited"]) == traversed
    assert {w["state"] for w in result["counterexamples"]} == failures
    edges = {e.id: e for e in model.transitions}
    for witness in result["counterexamples"]:
        previous = witness["trace"][0]["state"]
        for step in witness["trace"][1:]:
            edge = edges[step["transition"]]
            assert (edge.source, edge.target, edge.action) == (previous, step["state"], step["action"])
            previous = step["state"]


def test_bounded_eventuality_does_not_become_unbounded_liveness():
    model = transition_model()
    model["states"][0]["facts"] = ["safe"]
    model["transitions"].append({"id": "wait", "source": "start", "action": "wait", "target": "start", "interpretation": "Synthetic unbounded waiting branch"})
    parsed = t.FiniteModel.model_validate(model)
    report = t.check_model(parsed, t.Check(**selected(horizon=3, eventually_any=["done"])))
    failure = next(w for w in report["counterexamples"] if w["kind"] == "bounded_eventuality")
    assert len(failure["trace"]) == 4
    assert report["reachable_safety_complete"] and not report["scope"]["unbounded_liveness_proven"]
    guided = t.Check(**selected(horizon=3, mode="coverage_guided", walks=20, seed=4))
    a = t.check_model(parsed, guided)
    assert a == t.check_model(parsed, guided)
    assert not a["bounded_exhaustive"] and not a["reachable_safety_complete"]


def test_transition_determinism_terminal_and_differential_scope():
    model = transition_model()
    invalid = deepcopy(model)
    invalid["transitions"].append({**invalid["transitions"][0], "id": "duplicate"})
    with pytest.raises(ValidationError, match="one declared successor"):
        t.FiniteModel.model_validate(invalid)
    left = t.FiniteModel.model_validate(model)
    changed = deepcopy(model)
    changed["states"][1]["facts"] = ["safe"]
    right = t.FiniteModel.model_validate(changed)
    request = t.Differential(left_model_id=uuid4(), left_sha256="0"*64, right_model_id=uuid4(), right_sha256="0"*64,
                             left_initial="start", right_initial="start", observed_propositions=["done"], horizon=2)
    result = t.compare_models(left, right, request)
    assert result["status"] == "different"
    assert result["counterexample"]["trace"][0]["action"] == "finish"
    assert result["counterexample"]["trace"][-1]["left_observations"] == ["done"]
    hidden = t.compare_models(left, right, request.model_copy(update={"horizon": 0}))
    assert hidden["status"] == "no_difference_within_bound" and not hidden["finite_reachable_pair_closure_complete"]


@pytest.mark.parametrize("seed", range(20))
def test_vcg_matches_independent_item_assignment_welfare_and_pivots(seed):
    rng, items = random.Random(seed), ["a", "b", "c"]
    bundles = [["a"], ["b"], ["c"], ["a", "b"], ["a", "c"], ["b", "c"], ["a", "b", "c"]]
    bidders = [m.Bidder(id=f"bidder{i}", bids=[m.Bundle(items=items_, value=str(Fraction(rng.randrange(11), rng.randrange(1, 5))))
                                              for items_ in rng.sample(bundles, 4)]) for i in range(3)]
    result = m.vcg_profile(items, bidders)
    assert Fraction(result["reported_social_welfare"]) == independent_item_assignment(items, bidders)
    for bidder in bidders:
        other_value = sum((Fraction(row["reported_value"]) for owner, row in result["allocation"].items() if owner != bidder.id), Fraction(0))
        assert Fraction(result["payments"][bidder.id]) == independent_item_assignment(items, bidders, omit=bidder.id)-other_value
    assert not result["scope"]["auction_executed"]


def test_vcg_complementarity_prices_and_finite_incentive_grid():
    bidders = [m.Bidder(id="joint", bids=[m.Bundle(items=["a", "b"], value="10")]),
               m.Bidder(id="alice", bids=[m.Bundle(items=["a"], value="6")]),
               m.Bidder(id="bob", bids=[m.Bundle(items=["b"], value="6")])]
    result = m.vcg_profile(["a", "b"], bidders)
    assert result["reported_social_welfare"] == "12"
    assert result["payments"] == {"alice": "4", "bob": "4", "joint": "0"}
    request = m.Incentives(**approval(quote(context())), items=["a"], utility_unit="synthetic",
        domains=[{"bidder_id": name, "types": [{"id": "low", "bids": [{"items": ["a"], "value": "2"}]},
                                               {"id": "high", "bids": [{"items": ["a"], "value": "5"}]}]} for name in ("alice", "bob")])
    report = m.incentive_result(request)
    assert report["report_profiles_evaluated"] == 4 and report["unilateral_deviations_checked"] == 8
    assert report["maximum_positive_regret"] == "0" and report["no_profitable_deviation_on_declared_grid"]
    assert not report["scope"]["universal_strategy_proofness_claimed"]


def test_vcg_capacity_and_exact_arithmetic_limits_fail_instead_of_sampling():
    itemsets = [[name] for name in ("a", "b", "c", "d", "e", "f")]
    bidders = [m.Bidder(id=f"bidder{i}", bids=[m.Bundle(items=items_, value="1") for items_ in itemsets]) for i in range(6)]
    with pytest.raises(ValueError, match="50000"):
        m.vcg_profile(["a", "b", "c", "d", "e", "f"], bidders)


def test_symbolic_escrow_has_explicit_deadline_guards_and_conserves_every_state():
    request = m.Escrow(**approval(quote(context())), buyer="buyer", seller="seller", arbitrator="arbitrator", amount="100/3",
        utility_unit="test units", funding_deadline_step=2, delivery_deadline_step=4, acceptance_deadline_step=6,
        arbitration_seller_fraction="1/4")
    result = m.escrow_result(request)
    assert all(sum(Fraction(value) for value in row.values()) == Fraction(100, 3) for row in result["state_balances"].values())
    assert result["state_balances"]["settled"] == {"buyer": "25", "seller": "25/3", "escrow": "0"}
    edges = result["transition_model"]["transitions"]
    assert not any(e["source"] == "created_2" and e["action"] == "buyer.deposit" for e in edges)
    assert not any(e["action"] == "clock.acceptance_expired" and e["source"] != "delivered_6" for e in edges)
    assert result["check"]["reachable_safety_complete"] and not result["check"]["counterexamples"]
    assert not result["scope"]["blockchain_deployed"]


def independent_stable_model(model, facts):
    """Brute-force stable-model reduct oracle, independent of stratum scheduling."""
    atoms = [(p.key, value) for p in model.propositions for value in (False, True)]
    matches = []
    for switches in product((False, True), repeat=len(atoms)):
        candidate = {atom for atom, yes in zip(atoms, switches, strict=True) if yes}
        if not facts <= candidate:
            continue
        reduct = [rule for rule in model.rules if not any(c.absent and (c.key, c.value) in candidate for c in rule.conditions)]
        closure = set(facts)
        while True:
            next_ = closure | {(rule.conclusion.key, rule.conclusion.value) for rule in reduct
                               if all((c.key, c.value) in closure for c in rule.conditions if not c.absent)}
            if next_ == closure:
                break
            closure = next_
        if closure == candidate:
            matches.append(closure)
    assert len(matches) == 1
    return matches[0]


@pytest.mark.parametrize("seed", range(8))
def test_stratified_rule_engine_matches_independent_stable_model_enumeration(seed):
    rng, binding, data = random.Random(seed), quote(context()), rule_model()
    data["propositions"] = [{"key": f"p{i}", "meaning": "Finite declared ground proposition", "closed_world": True} for i in range(4)]
    data["rules"] = []
    for i in range(1, 4):
        data["rules"].append({"id": f"r{i}", "conditions": [{"key": f"p{rng.randrange(i)}", "value": bool(rng.randrange(2)), "absent": bool(rng.randrange(2))}],
                              "conclusion": {"key": f"p{i}", "value": bool(rng.randrange(2))},
                              "effective_from": "2020-01-01", "source_indices": [0], "interpretation": "Synthetic finite stratified inference"})
    model = j.RuleModel.model_validate(data)
    facts = {("p0", True)}
    oracle = independent_stable_model(model, facts)
    request = j.Evaluate(**selected(jurisdiction="synthetic-region", as_of="2024-01-01", facts=[fact(binding, "p0")], queries=[f"p{i}" for i in range(4)]))
    result = j.evaluate_rules(model, request)
    observed = {(row["key"], trace["value"]) for row in result["queries"] for trace in row["derivations"]}
    assert observed == oracle


def test_jurisdiction_keeps_conflict_and_unknown_without_logical_explosion():
    binding, data = quote(context()), rule_model()
    data["rules"].append({"id": "denial", "conditions": [{"key": "signed", "value": True}],
                          "conclusion": {"key": "eligible", "value": False}, "effective_from": "2020-01-01",
                          "source_indices": [0], "interpretation": "Opposing explicit rule retained for review"})
    model = j.RuleModel.model_validate(data)
    request = j.Evaluate(**selected(jurisdiction="synthetic-region", as_of="2024-01-01", facts=[fact(binding)], queries=["eligible", "unrelated"]))
    report = j.evaluate_rules(model, request)
    assert report["status"] == "conflict"
    assert [row["status"] for row in report["queries"]] == ["conflict", "unknown"]
    assert report["queries"][0]["depends_on_conflicting_assertion"]
    assert not report["scope"]["automatically_current_law"]


def test_jurisdiction_rejects_negative_cycles_and_undeclared_closed_world():
    data = rule_model()
    data["rules"][0]["conditions"] = [{"key": "signed", "value": True, "absent": True}]
    with pytest.raises(ValidationError, match="closed-world"):
        j.RuleModel.model_validate(data)
    data["propositions"][0]["closed_world"] = True
    data["rules"][0]["conclusion"] = {"key": "signed", "value": True}
    with pytest.raises(ValidationError, match="negation"):
        j.RuleModel.model_validate(data)


def test_jurisdiction_effective_end_is_exclusive_and_coverage_is_explicit():
    binding, data = quote(context()), rule_model()
    data["rules"][0]["effective_until"] = "2024-01-01"
    model = j.RuleModel.model_validate(data)
    request = j.Evaluate(**selected(jurisdiction="synthetic-region", as_of="2023-12-31", facts=[fact(binding)], queries=["eligible"]))
    assert j.evaluate_rules(model, request)["queries"][0]["status"] == "supported_true"
    expired = j.evaluate_rules(model, request.model_copy(update={"as_of": date(2024, 1, 1)}))
    assert expired["queries"][0]["status"] == "unknown" and expired["inactive_rules"] == ["eligibility"]
    future = j.evaluate_rules(model, request.model_copy(update={"as_of": date(2026, 1, 1)}))
    assert future["status"] == "outside_declared_coverage" and future["queries"][0]["status"] == "unknown"
    with pytest.raises(ValueError, match="jurisdiction"):
        j.evaluate_rules(model, request.model_copy(update={"jurisdiction": "elsewhere"}))


async def create_belief(ctx, binding):
    return await b.perform(ctx, "belief.define", {**approval(binding), "model": belief_model()})


async def completed(ctx, family):
    binding = quote(ctx)
    if family == "belief":
        model = await create_belief(ctx, binding)
        result = await b.perform(ctx, "belief.plan", {"model_id": model["record_id"], "model_sha256": model["payload_sha256"], "horizon": 2})
        return b, result, binding
    if family == "transition":
        model = await t.perform(ctx, "transition.define", {**approval(binding), "model": transition_model()})
        result = await t.perform(ctx, "transition.check", {"model_id": model["record_id"], "model_sha256": model["payload_sha256"], "horizon": 3})
        return t, result, binding
    if family == "interrogation":
        model = await create_belief(ctx, binding)
        request = question_request(binding).model_dump(mode="json")
        request.update(model_id=model["record_id"], model_sha256=model["payload_sha256"])
        result = await q.perform(ctx, "interrogation.rank", request)
        return q, result, binding
    if family == "mechanism":
        result = await m.perform(ctx, "mechanism.vcg", {**approval(binding), "items": ["a"], "utility_unit": "synthetic",
            "bidders": [{"id": "alice", "bids": [{"items": ["a"], "value": "5"}]}, {"id": "bob", "bids": [{"items": ["a"], "value": "3"}]}]})
        return m, result, binding
    model = await j.perform(ctx, "jurisdiction.define", {**approval(binding), "model": rule_model()})
    result = await j.perform(ctx, "jurisdiction.evaluate", {"model_id": model["record_id"], "model_sha256": model["payload_sha256"],
        "jurisdiction": "synthetic-region", "as_of": "2024-01-01", "facts": [fact(binding)], "queries": ["eligible", "unrelated"]})
    return j, result, binding


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["belief", "transition", "interrogation", "mechanism", "jurisdiction"])
async def test_complete_operations_replay_math_scope_lineage_and_reject_tampering(family):
    ctx = context()
    module, result, binding = await completed(ctx, family)
    record_id = UUID(result["record_id"])
    replay = await module.analysis_context(ctx, record_id)
    assert replay["deterministic_replay_verified"] and replay["result"] == result["result"]
    assert replay["scope"]["authority"] and replay["source_bindings"][0]["source_id"] == str(binding.source_id)
    assert ctx.store.records[record_id]["parents"]
    ctx.store.records[record_id]["payload"]["result"]["fabricated"] = True
    with pytest.raises(ValueError, match="replay"):
        await module.analysis_context(ctx, record_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["belief", "transition", "interrogation", "mechanism", "jurisdiction"])
async def test_withdrawn_sources_and_consent_deny_checked_result_reuse(family):
    ctx = context()
    module, result, binding = await completed(ctx, family)
    ctx.denied.add("memory" if family == "jurisdiction" else "simulation")
    with pytest.raises(ConsentRequired):
        await module.analysis_context(ctx, result["record_id"])
    ctx.denied.clear()
    ctx.store.withdrawn.add(binding.source_id)
    with pytest.raises(RecordUnavailable):
        await module.analysis_context(ctx, result["record_id"])


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_source", ["foreign", "opaque", "oversized", "wrong_quote"])
async def test_definition_source_failures_never_create_approved_model(bad_source):
    ctx = context()
    binding = quote(ctx, kind="threshold.package" if bad_source == "opaque" else "public_source",
                    owner=uuid4() if bad_source == "foreign" else None,
                    metadata={"encrypted_bytes": 600000} if bad_source == "oversized" else None)
    payload = {**approval(binding), "model": belief_model()}
    if bad_source == "wrong_quote":
        payload["sources"][0]["start"] = 1
    with pytest.raises((ValueError, RecordUnavailable)):
        await b.perform(ctx, "belief.define", payload)
    assert not ctx.store.writes
    if bad_source != "wrong_quote":
        assert not ctx.store.gets


@pytest.mark.asyncio
async def test_source_withdrawn_during_quote_read_prevents_definition_publication():
    ctx, binding = context(), None
    binding = quote(ctx)
    original = ctx.store.get

    async def withdraw_after_read(rid, kind=None):
        row = await original(rid, kind)
        if str(rid) == str(binding.source_id):
            ctx.store.withdrawn.add(binding.source_id)
        return row
    ctx.store.get = withdraw_after_read
    with pytest.raises(RecordUnavailable):
        await t.perform(ctx, "transition.define", {**approval(binding), "model": transition_model()})
    assert not ctx.store.writes


@pytest.mark.asyncio
async def test_question_answer_update_is_exact_source_bound_and_replayable():
    ctx = context()
    _, ranked, _ = await completed(ctx, "interrogation")
    answer = quote(ctx, "The synthetic observed answer is yes.")
    result = await q.perform(ctx, "interrogation.update", {"ranking_id": ranked["record_id"], "ranking_sha256": ranked["payload_sha256"],
        "question_id": "perfect", "answer": "yes", "answer_evidence": answer.model_dump(mode="json"), "owner_confirmed": True})
    assert result["result"]["posterior"] == {"bad": "0", "good": "1"}
    checked = await q.analysis_context(ctx, result["record_id"])
    assert checked["result"] == result["result"] and len(checked["source_bindings"]) == 3
    ctx.store.withdrawn.add(answer.source_id)
    with pytest.raises(RecordUnavailable):
        await q.analysis_context(ctx, result["record_id"])


@pytest.mark.asyncio
async def test_result_capacity_fails_instead_of_truncating_mandatory_record():
    ctx = context()
    with pytest.raises(ValueError, match="256-KiB"):
        await b.save_record(ctx, "belief.plan", {"mandatory": "x"*(256*1024)}, [])
    assert not ctx.store.writes


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["belief.update", "belief.design", "transition.differential",
                                       "mechanism.check_incentives", "mechanism.escrow_spec"])
async def test_remaining_checked_operation_routes_publish_and_replay(operation):
    ctx = context()
    binding = quote(ctx)
    if operation.startswith("belief."):
        saved = await create_belief(ctx, binding)
        payload = {"model_id": saved["record_id"], "model_sha256": saved["payload_sha256"]}
        if operation == "belief.update":
            payload.update(action="accept", observation="positive", observation_confirmed=True,
                           observation_evidence=binding.model_dump(mode="json"))
        else:
            payload.update(signals=["one", "two"], grid_denominator=7,
                           honest_disclosure_confirmed=True, receiver_model_disclosed=True)
        module = b
    elif operation == "transition.differential":
        left = await t.perform(ctx, "transition.define", {**approval(binding), "model": transition_model()})
        model = transition_model()
        model["states"][1]["facts"] = ["safe"]
        right = await t.perform(ctx, "transition.define", {**approval(binding), "model": model})
        payload = {"left_model_id": left["record_id"], "left_sha256": left["payload_sha256"],
                   "right_model_id": right["record_id"], "right_sha256": right["payload_sha256"],
                   "left_initial": "start", "right_initial": "start", "observed_propositions": ["done"], "horizon": 2}
        module = t
    elif operation == "mechanism.check_incentives":
        payload = {**approval(binding), "items": ["a"], "utility_unit": "synthetic",
                   "domains": [{"bidder_id": name, "types": [
                       {"id": "low", "bids": [{"items": ["a"], "value": "2"}]},
                       {"id": "high", "bids": [{"items": ["a"], "value": "5"}]}]} for name in ("alice", "bob")]}
        module = m
    else:
        payload = {**approval(binding), "buyer": "buyer", "seller": "seller", "arbitrator": "arbitrator",
                   "amount": "100", "utility_unit": "synthetic", "funding_deadline_step": 2,
                   "delivery_deadline_step": 4, "acceptance_deadline_step": 6, "arbitration_seller_fraction": "1/2"}
        module = m
    result = await module.perform(ctx, operation, payload)
    replay = await module.analysis_context(ctx, result["record_id"])
    assert replay["deterministic_replay_verified"] and replay["result"] == result["result"]
    assert replay["source_bindings"][0]["source_id"] == str(binding.source_id)
    ctx.store.withdrawn.add(binding.source_id)
    with pytest.raises(RecordUnavailable):
        await module.analysis_context(ctx, result["record_id"])
