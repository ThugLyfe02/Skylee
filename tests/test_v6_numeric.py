"""Real codec/statistical/algebraic/DFA checks; storage and tokenizer I/O are fixtures.

These tests do not represent a cloud, GPU, multi-tenant database or trained
model benchmark. NIST's published censored Weibull example is an independent
numerical oracle; graph and automata invariants use elementary finite oracles.
"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from itertools import product
import base64
import math
import random
from types import SimpleNamespace
from uuid import UUID, uuid4

import numpy as np
from pydantic import ValidationError
import pytest

from skylee.sovereign import automata as a, conjectures as c, dialect as d, spectral as s, survival as v
from skylee.sovereign.documents import canonical
from skylee.sovereign.frontier_common import sha
from skylee.sovereign.store import RecordUnavailable
from test_v5_geometry_memory import ASSUMPTIONS, context as memory_context, quote


def context():
    ctx = memory_context()
    ctx.allowed.add("simulation")
    return ctx


def fit_dialect(ctx=None):
    return d.Fit(passages=[quote(ctx, "credit allocation under reviewed assumptions; "*40)],
        assumptions=ASSUMPTIONS, owner_approved=True, max_entries=4)


def fit_survival(ctx=None):
    origin = datetime(2024, 1, 1, tzinfo=timezone.utc)
    observations = []
    for i, duration in enumerate([54, 187, 216, 240, 244, 335, 361, 373, 375, 386, 500, 500]):
        observations.append(quote(ctx, canonical({"item": f"concept_{i}", "started_at": origin.isoformat(),
            "ended_at": (origin+timedelta(days=duration)).isoformat(), "obsolete": i < 10}).decode()))
    return v.Fit(observations=observations, as_of=origin+timedelta(days=600), event_definition=ASSUMPTIONS,
        cohort_definition=ASSUMPTIONS, assumptions=ASSUMPTIONS, owner_approved=True, independent_censoring_approved=True)


def spectral_request(ctx=None, edges=None, keys=None):
    q = quote(ctx)
    edges = edges or [("a", "b", 1.0, 2.0), ("b", "c", 1.0, 3.0)]
    keys = keys or sorted({key for edge in edges for key in edge[:2]})
    return s.Analyze(vertices=[{"key": key, "evidence": q} for key in keys],
        edges=[{"source": left, "target": right, "weight": weight, "flow": flow, "evidence": q}
            for left, right, weight, flow in edges],
        measurement_definition=ASSUMPTIONS, assumptions=ASSUMPTIONS, owner_approved=True)


def conjecture_request(ctx=None, heldout_targets=None):
    samples = []
    for i, x in enumerate([0, 1, 2, 3, 4, 5]):
        target = x*x if i < 4 or heldout_targets is None else heldout_targets[i-4]
        samples.append(c.Observation(sample_id=f"sample_{i}", group_id=f"group_{i}",
            evidence=quote(ctx, canonical({"x": x, "target": target}).decode())))
    return c.Search(variables=[{"name": "x", "unit": "declared unit", "lower": -10, "upper": 10}],
        target_unit="squared declared units", training=samples[:4], heldout=samples[4:],
        rounds=2, max_candidates=256, assumptions=ASSUMPTIONS, owner_approved=True)


def automata_request(ctx=None, observations=None, **changes):
    observations = observations or [([], False), (["a"], True), (["a", "a"], False), (["a", "a", "a"], True)]
    return a.Learn(observations=[quote(ctx, canonical({"symbols": tokens, "accepted": label}).decode()) for tokens, label in observations],
        assumptions=ASSUMPTIONS, authorized_observations_approved=True, **changes)


def test_frozen_codec_roundtrips_unicode_and_literal_reference_strings():
    request = fit_dialect()
    dictionary = d.fit(request)["dictionary"]
    text = "reference 0 literal [ENTITY_1] αβ🧭\n"+request.passages[0].text
    encoded = d.encode(d.Encode(dictionary_id=uuid4(), passages=[quote(text=text)]), dictionary)
    assert d.abstractions.decode(base64.b64decode(encoded["packet_base64"])) == [text]
    assert not encoded["encryption"] and not encoded["provider_interpretation_verified"]
    assert encoded["cost"]["total_codec_bytes"] == len(base64.b64decode(encoded["packet_base64"]))
    assert encoded["cost"]["complete_dictionary_wire_json_bytes"] == len(canonical(encoded["wire"]))


def test_frozen_dictionary_never_retrains_on_new_payload():
    dictionary = ["repeated approved phrase"]
    encoded = d.encode(d.Encode(dictionary_id=uuid4(), passages=[quote(text="entirely unseen words "*40)]), dictionary)
    assert encoded["wire"]["dictionary"] == dictionary
    assert encoded["dictionary_sha256"] == sha(dictionary)
    assert encoded["cost"]["wire_saved_bytes"] < 0


@pytest.mark.parametrize("dictionary", [["x"], ["same", "same"], ["x"*257], [f"word_{i}" for i in range(17)]])
def test_dialect_rejects_invalid_dictionary_shapes(dictionary):
    with pytest.raises(ValueError):
        d.wire_format(["payload"], dictionary)


def test_ast_hash_cons_reuses_subexpressions_and_exactly_reconstructs():
    request = d.AstPack(expressions=[quote(text="(x + 1) * (x + 1)")]*4,
        variables=[{"name": "x", "lower": 0, "upper": 10}], assumptions=ASSUMPTIONS, owner_approved=True)
    result = d.pack_ast(request)
    assert len(result["nodes"]) == 4
    assert len(set(result["roots"])) == 1
    assert result["intervals"] == [[1, 121]]*4
    assert result["dag_json_bytes"] < result["expanded_ast_json_bytes"]
    assert result["exact_ast_reconstruction_verified"]


@pytest.mark.parametrize("expression", ["__import__('os')", "x.__class__", "1/x", "x**100", "(lambda: 0)()"])
def test_ast_rejects_code_and_domain_singularities(expression):
    request = d.AstPack(expressions=[quote(text=expression)], variables=[{"name": "x", "lower": -1, "upper": 1}], assumptions=ASSUMPTIONS, owner_approved=True)
    with pytest.raises(ValueError):
        d.pack_ast(request)


@pytest.mark.parametrize("nodes,roots", [([{"op": "neg", "children": [0]}], [0]),
    ([{"op": "number", "value": 1, "secret": 2}], [0]), ([{"op": "number", "value": True}], [0]),
    ([{"op": "number", "value": 1}], [True]), ([{"op": "execute", "children": []}], [0])])
def test_ast_decoder_rejects_cycles_opcodes_and_noncanonical_indices(nodes, roots):
    with pytest.raises(ValueError):
        d.unpack_ast(nodes, roots)


def test_ast_decoder_caps_expansion_before_bomb_materialization():
    nodes = [{"op": "number", "value": 1.0}]
    for i in range(1, 12):
        nodes.append({"op": "add", "children": [i-1, i-1]})
    with pytest.raises(ValueError, match="budget"):
        d.unpack_ast(nodes, [11])


def test_weibull_matches_independent_nist_reference():
    # NIST Handbook 8.4.1.3: scale 606.5280, shape 1.7208, log L -75.135.
    values = [(float(t), True) for t in [54, 187, 216, 240, 244, 335, 361, 373, 375, 386]]+[(500.0, False)]*10
    result = v.weibull(values)
    assert result["shape"] == pytest.approx(1.7208, abs=.00001)
    assert result["scale_days"] == pytest.approx(606.5280, abs=.001)
    assert result["log_likelihood"] == pytest.approx(-75.135, abs=.001)
    assert result["aic"] == pytest.approx(154.27, abs=.002)
    assert np.linalg.eigvalsh(result["log_parameter_covariance"]).min() > 0


def test_kaplan_meier_ties_use_event_before_censor_risk_set():
    report = v.km([(1.0, True), (1.0, False), (2.0, True), (3.0, False)])
    assert report["steps"][0]["at_risk"] == 4
    assert report["steps"][0]["survival"] == .75
    assert report["steps"][1]["survival"] == .375
    assert report["median_days"] == 2
    for row in report["steps"]:
        assert row["interval_95"][0] <= row["survival"] <= row["interval_95"][1]


@pytest.mark.parametrize("values", [[(1.0, False)]*4, [(2.0, True)]*4, [(1.0, True), (3.0, True), (4.0, False), (8.0, False)]])
def test_weibull_does_not_invent_identified_fit_with_insufficient_data(values):
    result = v.weibull(values)
    assert not result["available"]
    assert result["reason"]


def test_survival_forecast_has_monotone_probability_and_reported_extrapolation():
    fitted = v.fit(fit_survival())
    result = v.forecast(v.Forecast(fit_id=uuid4(), current_age_days=100, horizons_days=[1, 30, 365, 730]), fitted)
    probabilities = [row["conditional_event_probability"] for row in result["horizons"]]
    assert probabilities == sorted(probabilities)
    assert result["horizons"][-1]["extrapolates_beyond_observed_followup"]
    for row in result["horizons"]:
        assert 0 <= row["interval_95"][0] <= row["conditional_event_probability"] <= row["interval_95"][1] <= 1


def test_survival_exponential_special_case_conditional_age_invariance():
    fitted = {"weibull": {"available": True, "shape": 1, "scale_days": 20, "log_parameter_covariance": [[0, 0], [0, 0]]}, "observed_days_range": [1, 1000]}
    for age in [0, 10, 100]:
        request = v.Forecast(fit_id=uuid4(), current_age_days=age, horizons_days=[20])
        row = v.forecast(request, fitted)["horizons"][0]
        assert row["conditional_event_probability"] == pytest.approx(1-math.exp(-1))


def test_survival_rejects_future_dated_and_duplicated_lifetimes():
    request = fit_survival()
    with pytest.raises(ValueError, match="cutoff"):
        v.fit(request.model_copy(update={"as_of": datetime(2024, 2, 1, tzinfo=timezone.utc)}))
    with pytest.raises(ValueError, match="once"):
        v.fit(request.model_copy(update={"observations": [request.observations[0]]*4}))


@pytest.mark.parametrize("text", ['{"a": 1, "a": 2}', '{"a":NaN}', '{"a":Infinity}'])
def test_numerical_source_json_rejects_ambiguous_numbers(text):
    with pytest.raises(ValueError):
        v.strict_json(text)


def test_tree_hodge_flow_is_entirely_gradient_and_every_edge_is_bridge():
    result = s.analyze(spectral_request())
    assert result["weighted_energies"]["gradient"] == pytest.approx(13)
    assert result["weighted_energies"]["curl"] == pytest.approx(0, abs=1e-20)
    assert result["weighted_energies"]["harmonic"] == pytest.approx(0, abs=1e-20)
    assert all(edge["is_bridge"] and edge["edge_leverage"] == pytest.approx(1) for edge in result["edges"])
    assert result["verification"]["leverage_sum"] == pytest.approx(2)


def test_triangle_circulation_is_curl_and_four_cycle_is_harmonic():
    triangle = s.analyze(spectral_request(edges=[("a", "b", 1, 1), ("b", "c", 1, 1), ("c", "a", 1, 1)]))
    square = s.analyze(spectral_request(edges=[("a", "b", 1, 1), ("b", "c", 1, 1), ("c", "d", 1, 1), ("d", "a", 1, 1)]))
    assert triangle["weighted_energies"]["curl"] == pytest.approx(3)
    assert triangle["harmonic_space_dimension"] == 0
    assert square["weighted_energies"]["harmonic"] == pytest.approx(4)
    assert square["harmonic_space_dimension"] == 1
    assert square["cyclic_energy_fraction"] == pytest.approx(1)


def test_hodge_orientation_reversal_preserves_physical_decomposition():
    request = spectral_request(edges=[("a", "b", 2, 1), ("b", "c", 3, -2), ("a", "c", 4, 5)])
    first = s.analyze(request)
    changed = request.model_dump(mode="json")
    changed["edges"][0].update(source="b", target="a", flow=-1)
    second = s.analyze(s.Analyze.model_validate(changed))
    for name in first["weighted_energies"]:
        assert first["weighted_energies"][name] == pytest.approx(second["weighted_energies"][name])
    assert [r["zero_mean_component_potential"] for r in first["nodes"]] == pytest.approx([r["zero_mean_component_potential"] for r in second["nodes"]])


def test_disconnected_graph_has_separate_gauges_not_global_hierarchy():
    result = s.analyze(spectral_request(keys=["a", "b", "c", "isolated"], edges=[("a", "b", 1, 2)]))
    assert len(result["components"]) == 3
    assert not result["cross_component_potentials_comparable"]
    assert result["verification"]["expected_leverage_sum"] == 1


def test_random_weighted_hodge_energy_and_projection_identities():
    rng = random.Random(42)
    for _ in range(20):
        edges = [(f"v{i}", f"v{j}", rng.uniform(.1, 4), rng.uniform(-3, 3)) for i in range(5) for j in range(i+1, 5) if rng.random() < .7]
        result = s.analyze(spectral_request(keys=[f"v{i}" for i in range(5)], edges=edges))
        energy = result["weighted_energies"]
        assert sum(energy[name] for name in ["gradient", "curl", "harmonic"]) == pytest.approx(energy["total"], abs=1e-8)
        assert result["verification"]["cyclic_divergence_l2"] < 1e-8
        assert result["verification"]["harmonic_curl_l2"] < 1e-8


def test_symbolic_search_finds_quadratic_and_never_calls_heldout_for_ranking():
    good = c.search(conjecture_request())
    bad = c.search(conjecture_request(heldout_targets=[123, 456]))
    assert good["expression"] == bad["expression"]
    assert good["training"] == bad["training"]
    assert good["heldout"]["within_declared_tolerance"]
    assert not bad["heldout"]["within_declared_tolerance"]
    assert not good["heldout_used_for_selection"]
    assert not good["universal_validity_or_novelty_proved"]


def test_symbolic_search_honors_candidate_budget_and_domain_totality():
    request = conjecture_request().model_copy(update={"max_candidates": 16, "operators": ["div"]})
    result = c.search(request)
    assert result["candidate_attempts"] <= 16
    assert result["budget_exhausted"]
    assert result["invalid_candidates"] > 0


def test_conjecture_rejects_cross_partition_groups_or_duplicate_inputs():
    request = conjecture_request()
    data = request.model_dump(mode="json")
    data["heldout"][0]["group_id"] = data["training"][0]["group_id"]
    with pytest.raises(ValidationError, match="disjoint"):
        c.Search.model_validate(data)
    changed = deepcopy(request)
    changed.heldout[0].evidence = quote(text=canonical({"x": 0, "target": 0}).decode())
    with pytest.raises(ValueError, match="coordinates"):
        c.search(changed)


def test_conjecture_check_returns_new_counterexample_without_rewriting_winner():
    request = conjecture_request()
    candidate = {"request": request.model_dump(mode="json"), "result": c.search(request)}
    check = c.Check(candidate_id=uuid4(), observations=[{"sample_id": "new", "group_id": "new_group", "evidence": quote(text='{"x":6,"target":35}')}])
    result = c.check(check, candidate)
    assert result["counterexample_count"] == 1
    assert result["counterexamples"][0]["predicted"] == pytest.approx(36)
    assert not result["candidate_modified"]


def test_automata_learns_unary_parity_consistently_and_minimizes():
    result = a.learn(automata_request())
    assert result["minimal_hypothesis_states"] == 2
    assert result["training_consistency_verified"]
    for length in range(20):
        assert a.predict(result["model"], ["a"]*length)["accepted_by_hypothesis"] == (length % 2 == 1)


def test_passive_automata_budget_still_preserves_all_observed_labels():
    request = automata_request(max_merge_attempts=1)
    result = a.learn(request)
    assert result["merge_attempts"] == 1
    for trace in a.parsed(request)[0]:
        assert a.predict(result["model"], trace.symbols)["accepted_by_hypothesis"] == trace.accepted


def test_automata_language_product_finds_shortest_witness_and_equivalence():
    left = a.learn(automata_request())["model"]
    right = deepcopy(left)
    for row in right["states"]:
        row["accepting"] = not row["accepting"]
    assert a.language_check(left, left, 100)["equivalent"] is True
    different = a.language_check(left, right, 100)
    assert different["equivalent"] is False and different["witness"] == []
    assert different["left_accepts"] != different["right_accepts"]


def test_automata_counterexample_matches_independent_bounded_word_enumeration():
    observations = [([], False), (["a"], True), (["b"], False), (["a", "b"], True), (["b", "a"], False)]
    left = a.learn(automata_request(observations=observations))["model"]
    other = [([], False), (["a"], True), (["b"], False), (["a", "b"], False), (["b", "a"], True)]
    right = a.learn(automata_request(observations=other))["model"]
    report = a.language_check(left, right, 1000)
    for length in range(len(report["witness"])):
        for word in product(left["alphabet"], repeat=length):
            assert a.predict(left, list(word))["accepted_by_hypothesis"] == a.predict(right, list(word))["accepted_by_hypothesis"]
    assert a.predict(left, report["witness"])["accepted_by_hypothesis"] != a.predict(right, report["witness"])["accepted_by_hypothesis"]


def test_automata_incomplete_product_cannot_assert_equivalence():
    model = {"alphabet": ["a"], "initial": 0, "states": [{"id": i, "accepting": False, "transitions": {"a": (i+1)%5}} for i in range(5)]}
    result = a.language_check(model, model, 4)
    assert result["equivalent"] is None
    assert result["status"] == "inconclusive_product_state_budget"


@pytest.mark.parametrize("observations", [[(["a"], True), (["a"], False)], [([], True), (["a"], True)],
    [([str(i)], i % 2 == 1) for i in range(9)]])
def test_automata_rejects_inconsistent_or_unidentifiable_samples(observations):
    with pytest.raises(ValueError):
        a.learn(automata_request(observations=observations))


def test_automata_prefix_tree_limit_and_unknown_prediction_symbol():
    traces = [(list(f"{i:06b}")+["t"]*18, i % 2 == 1) for i in range(64)]
    with pytest.raises(ValueError, match="128"):
        a.learn(automata_request(observations=traces))
    model = a.learn(automata_request())["model"]
    with pytest.raises(ValueError, match="alphabet"):
        a.predict(model, ["unknown"])


FAMILIES = [(d, "dialect.fit", fit_dialect), (v, "survival.fit", fit_survival),
    (s, "spectral.analyze", spectral_request), (c, "conjecture.search", conjecture_request), (a, "automata.learn", automata_request)]


@pytest.mark.asyncio
@pytest.mark.parametrize("module,operation,builder", FAMILIES)
async def test_numerical_workflows_replay_and_source_revocation(module, operation, builder):
    ctx = context()
    request = builder(ctx)
    result = await module.perform(ctx, operation, request.model_dump(mode="json"))
    replay = await module.analysis_context(ctx, result["record_id"])
    assert replay["verification"]["deterministic_replay_matches"]
    first = UUID(result["source_bindings"][0]["source_id"])
    ctx.store.withdrawn.add(first)
    with pytest.raises(RecordUnavailable):
        await module.analysis_context(ctx, result["record_id"])


@pytest.mark.asyncio
@pytest.mark.parametrize("module,operation,builder", FAMILIES)
async def test_numerical_replay_rejects_result_mutation(module, operation, builder):
    ctx = context()
    result = await module.perform(ctx, operation, builder(ctx).model_dump(mode="json"))
    ctx.store.records[UUID(result["record_id"])]["payload"]["result"]["injected_certainty"] = True
    with pytest.raises(ValueError):
        await module.analysis_context(ctx, result["record_id"])


@pytest.mark.asyncio
@pytest.mark.parametrize("module,operation,builder", FAMILIES)
async def test_numerical_operations_reject_cross_owner_and_missing_consent(module, operation, builder):
    ctx = context()
    request = builder(ctx)
    for row in ctx.store.records.values():
        row["owner"] = uuid4()
    with pytest.raises(RecordUnavailable):
        await module.perform(ctx, operation, request.model_dump(mode="json"))
    ctx.allowed.clear()
    with pytest.raises(PermissionError):
        await module.perform(ctx, operation, request.model_dump(mode="json"))
    assert not ctx.store.writes


@pytest.mark.asyncio
async def test_dialect_encode_decode_and_local_tokenizer_revision_gate():
    ctx = context()
    dictionary = await d.perform(ctx, "dialect.fit", fit_dialect(ctx).model_dump(mode="json"))
    tokenizer = SimpleNamespace(is_fast=True, backend_tokenizer=SimpleNamespace(to_str=lambda: '{"test_fixture":"byte_tokenizer_v1"}'))
    class TokenizerFixture:
        is_fast = True
        backend_tokenizer = tokenizer.backend_tokenizer
        def __call__(self, text, **kwargs):
            assert kwargs == {"add_special_tokens": False, "truncation": False}
            return {"input_ids": list(text.encode())}
    class ModelsFixture:
        _embed = SimpleNamespace(tokenizer=TokenizerFixture())
        def ensure(self):
            return None
        async def call(self, fn):
            return fn()
    ctx.models = ModelsFixture()
    q = quote(ctx, "new text with approved assumptions; "*10)
    request = d.Encode(dictionary_id=dictionary["record_id"], passages=[q], measure_local_tokenizer=True)
    result = await d.perform(ctx, "dialect.encode", request.model_dump(mode="json"))
    assert result["result"]["local_token_accounting"]["raw_json_tokens"] == result["result"]["cost"]["raw_json_bytes"]
    decoded = await d.perform(ctx, "dialect.decode", {"packet_id": result["record_id"]})
    assert decoded["result"]["documents"] == [q.text]
    ctx.models._embed.tokenizer.backend_tokenizer = SimpleNamespace(to_str=lambda: '{"test_fixture":"changed_revision"}')
    with pytest.raises(ValueError, match="revision"):
        await d.analysis_context(ctx, result["record_id"])


@pytest.mark.asyncio
async def test_survival_forecast_and_automata_comparison_replay():
    ctx = context()
    fitted = await v.perform(ctx, "survival.fit", fit_survival(ctx).model_dump(mode="json"))
    forecast = await v.perform(ctx, "survival.forecast", {"fit_id": fitted["record_id"], "current_age_days": 10, "horizons_days": [30, 365]})
    assert (await v.analysis_context(ctx, forecast["record_id"]))["result"]["horizons"]
    learned = await a.perform(ctx, "automata.learn", automata_request(ctx).model_dump(mode="json"))
    comparison = await a.perform(ctx, "automata.check", {"left_id": learned["record_id"], "right_id": learned["record_id"]})
    assert (await a.analysis_context(ctx, comparison["record_id"]))["result"]["equivalent"] is True
    prediction = await a.perform(ctx, "automata.predict", {"model_id": learned["record_id"], "traces": [quote(ctx, '{"symbols":["a"]}').model_dump(mode="json")]})
    assert prediction["result"]["predictions"][0]["accepted_by_hypothesis"]


@pytest.mark.asyncio
@pytest.mark.parametrize("module,operation,builder,function", [
    (d, "dialect.fit", fit_dialect, "fit"), (v, "survival.fit", fit_survival, "fit"),
    (s, "spectral.analyze", spectral_request, "analyze"), (c, "conjecture.search", conjecture_request, "search"),
    (a, "automata.learn", automata_request, "learn")])
async def test_numerical_publication_rechecks_source_after_computation(monkeypatch, module, operation, builder, function):
    ctx = context()
    request = builder(ctx)
    original = getattr(module, function)
    source = next(iter(ctx.store.records))
    def withdraw(*args):
        result = original(*args)
        ctx.store.withdrawn.add(source)
        return result
    monkeypatch.setattr(module, function, withdraw)
    with pytest.raises(RecordUnavailable):
        await module.perform(ctx, operation, request.model_dump(mode="json"))
    assert not ctx.store.writes


@pytest.mark.asyncio
async def test_frozen_dictionary_rejects_packet_recursion_before_recursive_read():
    ctx = context()
    dictionary = await d.perform(ctx, "dialect.fit", fit_dialect(ctx).model_dump(mode="json"))
    packet = await d.perform(ctx, "dialect.encode", d.Encode(dictionary_id=dictionary["record_id"], passages=[quote(ctx, "a bounded independent payload")]).model_dump(mode="json"))
    rid = UUID(packet["record_id"])
    ctx.store.records[rid]["payload"]["request"]["dictionary_id"] = str(rid)
    with pytest.raises(RecordUnavailable):
        await d.analysis_context(ctx, rid)


@pytest.mark.parametrize("age,horizons", [(1e-300, [1.0]), (0, [1e-300]), (0, [1, 1]), (0, [math.nan])])
def test_survival_forecasts_reject_subresolution_and_ambiguous_horizons(age, horizons):
    with pytest.raises(ValidationError):
        v.Forecast(fit_id=uuid4(), current_age_days=age, horizons_days=horizons)


def test_weibull_covariance_matches_numerical_observed_information():
    values = [(float(t), True) for t in [54, 187, 216, 240, 244, 335, 361, 373, 375, 386]]+[(500.0, False)]*10
    result = v.weibull(values)
    point = np.log([result["scale_days"], result["shape"]])
    def nll(parameters):
        log_scale, log_shape = parameters
        shape = math.exp(log_shape)
        return sum(-log_shape-(shape-1)*math.log(t)+shape*log_scale if event else 0 for t, event in values)+sum(math.exp(shape*(math.log(t)-log_scale)) for t, _ in values)
    h = .0001
    hessian = np.empty((2, 2))
    for i in range(2):
        for j in range(2):
            ei, ej = np.eye(2)[i]*h, np.eye(2)[j]*h
            hessian[i, j] = (nll(point+ei+ej)-nll(point+ei-ej)-nll(point-ei+ej)+nll(point-ei-ej))/(4*h*h)
    assert np.asarray(result["log_parameter_covariance"]) == pytest.approx(np.linalg.inv(hessian), rel=1e-5)


def test_passive_learning_consistency_over_random_finite_languages():
    rng = random.Random(93)
    words = [list(word) for size in range(5) for word in product("ab", repeat=size)]
    for _ in range(20):
        samples = [(word, bool(rng.getrandbits(1))) for word in rng.sample(words, 18)]
        result = a.learn(automata_request(observations=samples, max_merge_attempts=128))
        for word, expected in samples:
            assert a.predict(result["model"], word)["accepted_by_hypothesis"] == expected
