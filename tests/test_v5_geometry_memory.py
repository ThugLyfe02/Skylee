"""Finite mathematical oracles and ownership/lineage contracts for V5.

Storage, consent and local-model I/O use explicit test fixtures. The codec,
exact transport, graph search, NumPy factorization and anomaly fitting are real.
No cloud, GPU or production confidentiality test is represented by this suite.
"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from fractions import Fraction as F
from itertools import permutations
import base64
import json
import math
import random
from types import SimpleNamespace
from uuid import UUID, uuid4

import numpy as np
from pydantic import ValidationError
import pytest

from skylee.sovereign import abstractions as a, geometry as g, immune as i, structural as s, tensor_memory as t
from skylee.sovereign.documents import canonical
from skylee.sovereign.frontier_common import Quote, sha
from skylee.sovereign.store import RecordUnavailable
from test_v4_proof_causal import StoreFixture

ASSUMPTIONS = "Explicit synthetic encoding approved only for this finite test; no real-world truth claim."


class CheckedStore(StoreFixture):
    async def describe(self, rid, kind=None):
        result = await super().describe(rid, kind)
        result["content_hash"] = sha(self.records[UUID(str(rid))]["payload"])
        return result

    async def create(self, kind, payload, parents=None, metadata=None):
        if self.ctx.scopes-self.ctx.allowed:
            raise PermissionError("Test consent fence rejected publication")
        return await super().create(kind, payload, parents, metadata)


def context():
    ctx = SimpleNamespace(owner=uuid4(), tenant=uuid4(), read_sources=set(), scopes=set(),
        allowed={"memory", "training"}, deadlines=[], models=None, settings=SimpleNamespace(embedding="test-only-model"))
    ctx.store = CheckedStore(ctx)
    async def require(scope):
        if scope not in ctx.allowed:
            raise PermissionError("Consent denied")
        ctx.scopes.add(scope)
        return 1
    def valid_until(deadline):
        if deadline.tzinfo is None or deadline <= datetime.now(timezone.utc):
            raise ValueError("Publication deadline expired")
        ctx.deadlines.append(deadline)
    ctx.require_consent, ctx.require_valid_until = require, valid_until
    return ctx


def quote(ctx=None, text=ASSUMPTIONS, *, kind="public_source", owner=None, metadata=None):
    payload = {"text": text}
    rid = ctx.store.add(kind, payload, owner=owner, metadata=metadata) if ctx else uuid4()
    return Quote(source_id=rid, payload_sha256=sha(payload), pointer="/text", start=0, text=text)


def embedding(binding=None, **changes):
    q = binding or quote()
    result = {"points": [{"key": "origin", "evidence": q, "tangent": [0, 0]},
                         {"key": "point", "evidence": q, "tangent": [1, 0]}],
        "dimensions": 2, "assumptions": ASSUMPTIONS, "owner_approved": True}
    result.update(changes)
    return g.Embed.model_validate(result)


def graph(edges, *, keys=None, binding=None, alpha="1/2", day=1):
    q = binding or quote()
    keys = keys or sorted({name for pair in edges for name in pair[:2]})
    return g.Curvature(vertices=[{"key": key, "evidence": q} for key in keys],
        edges=[{"source": left, "target": right, "length": length, "evidence": q} for left, right, length in edges],
        observed_at=datetime(2026, 1, day, tzinfo=timezone.utc), laziness=alpha,
        assumptions=ASSUMPTIONS, owner_approved=True)


def structure(keys, edges, *, binding=None, attributes=None):
    q = binding or quote()
    return s.Define(name="Declared finite relation", assumptions=ASSUMPTIONS, owner_approved=True,
        nodes=[{"key": key, "kind": "item", "label": key, "attributes": (attributes or {}).get(key, {}), "evidence": q} for key in keys],
        relations=[{"name": "link", "argument_kinds": ["item", "item"]}],
        facts=[{"relation": "link", "arguments": list(pair), "evidence": q} for pair in edges])


def tensor_request(array, ctx=None, **changes):
    value = {"description": ASSUMPTIONS, "values": array.ravel().tolist()}
    rid = ctx.store.add("numeric.dataset", value) if ctx else uuid4()
    binding = Quote(source_id=rid, payload_sha256=sha(value), pointer="/description", start=0, text=ASSUMPTIONS)
    request = {"source": {"source_id": rid, "payload_sha256": sha(value), "pointer": "/values", "evidence": binding},
        "shape": list(array.shape), "assumptions": ASSUMPTIONS, "owner_approved": True, **changes}
    return t.Decompose.model_validate(request)


def fit_request(ctx=None, *, normal_heldout=.5, **changes):
    sets = {}
    for name, count, number in (("training", 4, .5), ("calibration", 19, .5), ("heldout", 20, normal_heldout)):
        texts = [json.dumps({"activity": number}) for _ in range(count)]
        payload = {"rows": texts}
        rid = ctx.store.add("numeric.dataset", payload) if ctx else uuid4()
        sets[name] = [{"sample_id": f"{name}_{n}", "group_id": f"{name}_group_{n}", "label": "normal",
            "evidence": {"source_id": rid, "payload_sha256": sha(payload), "pointer": f"/rows/{n}", "start": 0, "text": text}}
            for n, text in enumerate(texts)]
    return i.Fit.model_validate({"features": [{"name": "activity", "unit": "declared ratio", "lower": 0, "upper": 1}],
        **sets, "assumptions": ASSUMPTIONS, "owner_approved": True, **changes})


def fit_arrays(request):
    return [np.asarray([i.parse_features(o.evidence.text, request.features, require_domain=True)[0] for o in observations])
        for observations in (request.training, request.calibration, request.heldout)]


def test_hyperbolic_distance_known_radial_value_symmetry_and_triangle():
    point = [math.tanh(.25), 0]
    assert g.poincare_distance([0, 0], point) == pytest.approx(.5)
    points = [[0, 0], [.1, .2], [-.3, .1], [.6, -.2]]
    for x in points:
        assert g.poincare_distance(x, x) == 0
        for y in points:
            assert g.poincare_distance(x, y) == pytest.approx(g.poincare_distance(y, x))
            for z in points:
                assert g.poincare_distance(x, z) <= g.poincare_distance(x, y)+g.poincare_distance(y, z)+1e-12


@pytest.mark.parametrize("x,y,c", [([1, 0], [0, 0], 1), ([0, 0], [0], 1), ([math.nan, 0], [0, 0], 1), ([0, 0], [0, 0], -1)])
def test_hyperbolic_metric_rejects_invalid_ball_inputs(x, y, c):
    with pytest.raises(ValueError):
        g.poincare_distance(x, y, c)


def test_origin_exponential_map_and_clipping_respect_declared_curvature():
    request = embedding(curvature=4, tangent_scale=.5)
    result = g.map_vectors(request, [p.tangent for p in request.points])
    assert result["distance_matrix"][0][1] == pytest.approx(1)
    assert not result["semantic_hierarchy_verified"]
    clipped = embedding(points=[{"key": "a", "evidence": quote(), "tangent": [10, 10]},
                                {"key": "b", "evidence": quote(), "tangent": [-10, -10]}], boundary_radius=.5)
    result = g.map_vectors(clipped, [p.tangent for p in clipped.points])
    assert result["radially_clipped_points"] == 2
    assert max(np.linalg.norm(row) for row in result["coordinates"]) <= .5+1e-12


def test_local_projection_is_real_svd_but_does_not_claim_hierarchy_training():
    request = embedding(points=[{"key": key, "evidence": quote()} for key in ("a", "b", "c")], mode="local_embedding")
    vectors = np.zeros((3, 384))
    vectors[0, 0], vectors[1, 1], vectors[2, 2] = 1, 1, 1
    result = g.map_vectors(request, vectors.tolist())
    assert result["projection"]["retained_euclidean_variance"] == pytest.approx(1)
    assert not result["projection"]["trained_hierarchy"]
    with pytest.raises(ValueError):
        g.map_vectors(request, np.zeros((3, 384)).tolist())


def test_transport_matches_independent_two_by_two_linear_oracle():
    rng = random.Random(17)
    for _ in range(50):
        a, b = [F(rng.randint(0, 10), 10)], [F(rng.randint(0, 10), 10)]
        a.append(1-a[0]); b.append(1-b[0])
        cost = [[F(rng.randint(0, 20), 3) for _ in range(2)] for _ in range(2)]
        lower, upper = max(F(0), a[0]+b[0]-1), min(a[0], b[0])
        def objective(x):
            return cost[0][0]*x+cost[0][1]*(a[0]-x)+cost[1][0]*(b[0]-x)+cost[1][1]*(1-a[0]-b[0]+x)
        expected = min(objective(lower), objective(upper))
        result = g.transport(a, b, cost)
        assert F(result["wasserstein"]) == expected
        assert g.verify_transport(a, b, cost, result)


def test_transport_certificate_detects_mass_dual_and_objective_tampering():
    left, right, cost = [F(1, 2), F(1, 2)], [F(1, 3), F(2, 3)], [[F(0), F(1)], [F(1), F(0)]]
    result = g.transport(left, right, cost)
    assert F(result["wasserstein"]) == F(1, 6)
    for field, replacement in (("plan", [["1", "0"], ["0", "0"]]), ("dual_left", ["9", "9"]), ("wasserstein", "0")):
        assert not g.verify_transport(left, right, cost, {**result, field: replacement})


@pytest.mark.parametrize("edges,expected", [([("a", "b", "1")], "1"),
    ([("a", "b", "1"), ("b", "c", "1"), ("a", "c", "1")], "3/4"),
    ([("a", "b", "1"), ("b", "c", "1")], "1/2")])
def test_known_ollivier_curvatures(edges, expected):
    result = g.graph_curvature(graph(edges))
    assert {edge["curvature"] for edge in result["edges"]} == {expected}
    assert result["all_transport_certificates_verified"]
    assert not result["paradigm_shift_or_factual_truth_verified"]


def test_graph_distance_uses_shortest_metric_not_raw_edge_length():
    request = graph([("a", "b", "10"), ("a", "c", "1"), ("c", "b", "1")])
    result = g.graph_curvature(request)
    assert next(row for row in result["edges"] if row["source"] == "a" and row["target"] == "b")["metric_distance"] == "2"
    with pytest.raises(ValueError, match="connected"):
        g.graph_curvature(graph([("a", "b", "1")], keys=["a", "b", "c"]))
    with pytest.raises(ValueError):
        g.rational("1/0")


def test_dictionary_codec_exact_unicode_and_full_cost_identity():
    documents = [" αβ契約 \n"*20, "No repeated substring: 123 🧭", ""]
    packet, cost = a.encode(documents, ["αβ契約 ".encode()])
    assert a.decode(packet) == documents
    assert cost["total_codec_bytes"] == len(packet) == cost["header_bytes"]+cost["dictionary_bytes"]+cost["data_bytes"]
    assert cost["raw_utf8_bytes"] == sum(len(text.encode()) for text in documents)


def test_finite_mdl_selection_pays_for_dictionary_and_never_worsens_baseline():
    text = "Explicit assumptions retain exact provenance. "*100
    request = a.Compress(passages=[quote(text=text)], assumptions=ASSUMPTIONS, owner_approved=True)
    result = a.compress(request)
    assert result["saved_codec_bytes"] > 0 and result["cost"]["dictionary_bytes"] > 0
    assert a.decode(base64.b64decode(result["content_base64"])) == [text]
    assert result["accepted_codec_sizes"] == sorted(result["accepted_codec_sizes"], reverse=True)
    assert len(set(result["accepted_codec_sizes"])) == len(result["accepted_codec_sizes"])
    literal = a.compress(a.Compress(passages=[quote(text="a b c")], assumptions=ASSUMPTIONS, owner_approved=True))
    assert literal["saved_codec_bytes"] == 0 and literal["cost"]["total_codec_bytes"] > literal["cost"]["raw_utf8_bytes"]


def test_dictionary_decoder_rejects_noncanonical_truncation_reference_and_trailing_bytes():
    packet, _ = a.encode(["some exact text"], [])
    for malformed in (packet[:-1], packet+b"x", a.MAGIC+b"\x80\x00\x01\x00",
                      a.MAGIC+b"\x00\x01\x02\x01\x00", b"not-an-archive"):
        with pytest.raises(ValueError):
            a.decode(malformed)


def test_dictionary_decoder_caps_expansion_and_candidate_work():
    # A short reference stream cannot expand to an unbounded plaintext.
    word = b"z"*256
    stream = b"\x01\x00"*126
    packet = a.MAGIC+a.varint(1)+a.varint(len(word))+word+a.varint(1)+a.varint(len(stream))+stream
    with pytest.raises(ValueError, match="budget"):
        a.decode(packet)
    with pytest.raises(ValueError, match="token budget"):
        a.candidates(["x "*8193], 2, 1)
    with pytest.raises(ValidationError):
        a.Compress(passages=[quote(), quote().model_copy(update={"text": ""})], assumptions=ASSUMPTIONS, owner_approved=False)


def test_structural_exact_relations_and_non_induced_difference():
    pattern = structure(["a", "b"], [("a", "b")])
    target = structure(["x", "y"], [("x", "y"), ("y", "x")])
    request = s.Match(pattern_id=uuid4(), target_id=uuid4(), mode="subgraph")
    found = s.find_witness(pattern, target, request)
    assert found["status"] == "matched" and s.verify_witness(pattern, target, found["mapping"], "subgraph")
    assert s.find_witness(pattern, target, request.model_copy(update={"mode": "induced_subgraph"}))["status"] == "no_match"
    assert not s.verify_witness(pattern, target, {"a": "x", "b": "x"}, "subgraph")


def test_structural_search_matches_independent_bruteforce_relational_oracle():
    rng = random.Random(38)
    for _ in range(35):
        keys = ["a", "b", "c"]
        pairs = [(x, y) for x in keys for y in keys]
        pe = {edge for edge in pairs if rng.random() < .35}
        te = {edge for edge in pairs if rng.random() < .35}
        pattern, target = structure(keys, pe), structure(keys, te)
        expected = any({(dict(zip(keys, image))[x], dict(zip(keys, image))[y]) for x, y in pe} == te for image in permutations(keys))
        result = s.find_witness(pattern, target, s.Match(pattern_id=uuid4(), target_id=uuid4()))
        assert (result["status"] == "matched") == expected
        if expected:
            assert result["witness_verified"] and not result["semantic_equivalence_verified"]


def test_structural_budget_is_inconclusive_not_false_no_match():
    pattern, target = structure(["a", "b", "c"], []), structure(["x", "y", "z"], [])
    result = s.find_witness(pattern, target, s.Match(pattern_id=uuid4(), target_id=uuid4(), max_states=1))
    assert result["status"] == "inconclusive" and not result["search_exhausted"]


def test_structural_attributes_types_and_repeated_variables_are_preserved():
    pattern = structure(["a"], [("a", "a")], attributes={"a": {"unit": "USD"}})
    target = structure(["x"], [("x", "x")], attributes={"x": {"unit": "EUR"}})
    request = s.Match(pattern_id=uuid4(), target_id=uuid4())
    assert s.find_witness(pattern, target, request)["status"] == "no_match"
    assert s.find_witness(pattern, target, request.model_copy(update={"match_attributes": False}))["status"] == "matched"
    target = structure(["x", "y"], [("x", "y")])
    assert s.find_witness(pattern, target, request.model_copy(update={"mode": "subgraph", "match_attributes": False}))["status"] == "no_match"
    data = target.model_dump(mode="json")
    data["facts"][0]["arguments"][1] = "missing"
    with pytest.raises(ValidationError):
        s.Define.model_validate(data)


def test_tensor_rank_one_factorization_reconstruction_and_storage_accounting():
    array = np.einsum("i,j,k->ijk", np.arange(1., 5), np.array([2., 3., 5.]), np.array([1., -1.]))
    request = tensor_request(array, relative_tolerance=1e-12)
    result = t.decompose(array, request)
    cores = t.decode_cores(request.shape, result["cores"])
    assert result["ranks"] == [1, 1, 1, 1]
    assert np.allclose(t.reconstruct(cores), array, rtol=1e-12, atol=1e-12)
    report = result["report"]
    assert report["core_float64_bytes"] == 8*(4+3+2)
    assert report["raw_float64_bytes"] == array.size*8
    assert report["core_json_bytes"] == len(canonical(result["cores"]))
    assert report["requested_tolerance_met"] and not report["exact_losslessness_claimed"]


def test_tensor_rank_cap_reports_real_unmet_tolerance_and_error_bound():
    array = np.diag(np.array([4., 3., 2., 1.]))
    request = tensor_request(array, max_rank=1, relative_tolerance=0)
    result = t.decompose(array, request)
    assert result["report"]["frobenius_error"] == pytest.approx(math.sqrt(14))
    assert result["report"]["discarded_energy_error_bound"] == pytest.approx(math.sqrt(14))
    assert not result["report"]["requested_tolerance_met"]
    assert result["rank_cap_limited_axes"] == [True]


def test_tensor_contraction_and_dense_reference_with_cauchy_schwarz_bound():
    array = np.arange(24., dtype=np.float64).reshape(2, 3, 4)
    request = tensor_request(array, max_rank=1, relative_tolerance=0)
    result = t.decompose(array, request)
    cores = t.decode_cores(request.shape, result["cores"])
    for query, reference in ((t.Query(tensor_id=uuid4(), mode="entry", indices=[1, 2, 3]), array[1, 2, 3]),
            (t.Query(tensor_id=uuid4(), mode="sum"), float(array.sum())),
            (t.Query(tensor_id=uuid4(), mode="contract", weights=[[2, -1], [1, 2, 0], [1, 0, -1, 2]]),
             np.einsum("ijk,i,j,k", array, [2, -1], [1, 2, 0], [1, 0, -1, 2]))):
        answer = t.contraction(array, cores, query, result["report"]["frobenius_error"])
        assert answer["dense_float64_reference"] == pytest.approx(reference)
        assert answer["absolute_error"] <= answer["cauchy_schwarz_error_bound"]+answer["comparison_roundoff_allowance"]


def test_zero_tensor_has_finite_rank_one_representation():
    array = np.zeros((3, 4, 2), dtype=np.float64)
    request = tensor_request(array, relative_tolerance=0)
    result = t.decompose(array, request)
    assert result["ranks"] == [1, 1, 1, 1] and result["report"]["relative_error"] == 0
    assert result["report"]["requested_tolerance_met"]


@pytest.mark.parametrize("value", ['[1, NaN]', '[1, Infinity]', '[1, true]', '[[1], [2]]', '[1]', [1, float("inf")], [1, 10**1000]])
def test_tensor_numeric_parser_rejects_invalid_or_unbounded_data(value):
    with pytest.raises(ValueError):
        t.flat_values(value, 2)


def test_tensor_rejects_invalid_core_rank_and_query_axis():
    array = np.ones((2, 2), dtype=np.float64)
    request = tensor_request(array)
    result = t.decompose(array, request)
    bad = deepcopy(result["cores"])
    bad[-1][0][0].append(1)
    with pytest.raises(ValueError):
        t.decode_cores(request.shape, bad)
    with pytest.raises(ValueError):
        t.contraction(array, t.decode_cores(request.shape, result["cores"]), t.Query(tensor_id=uuid4(), indices=[2, 0]), 0)
    with pytest.raises(ValidationError):
        tensor_request(array, shape=[64]*8)


def test_negative_selection_excludes_training_and_calibration_ties_are_conservative():
    request = fit_request()
    result = i.fit_model(request, *fit_arrays(request))
    model = result["model"]
    training = fit_arrays(request)[0]
    assert len(model["detectors"]) > 0
    assert i.rms_distance(training, np.array(model["detectors"])).min() > request.detector_radius
    assert result["calibration"]["threshold"] == 0
    assert result["calibration"]["quantile_rank_one_based"] == 19
    assert result["validation"]["false_positive_groups"] == 0
    assert result["validation"]["fpr_wilson_95_interval"][1] == pytest.approx(.16112515805281938)
    assert result["validation"]["activation_gate_passed"] and not result["automatically_activated"]
    assert result == i.fit_model(request, *fit_arrays(request))


def test_negative_selection_reports_exhausted_candidate_budget_without_fake_detectors():
    request = fit_request(detector_radius=1, candidate_budget=5)
    result = i.fit_model(request, *fit_arrays(request))
    assert result["model"]["detectors"] == [] and result["model"]["candidate_attempts"] == 5
    assert not result["model"]["unknown_space_coverage_verified"]


def test_heldout_regression_prevents_advisory_activation():
    request = fit_request(normal_heldout=.99)
    result = i.fit_model(request, *fit_arrays(request))
    assert result["validation"]["false_positive_groups"] == 20
    assert not result["validation"]["activation_gate_passed"]
    fit = {"result": result}
    activation = i.Activate(fit_id=uuid4(), fit_sha256=sha(fit), owner_approved=True, review=ASSUMPTIONS)
    with pytest.raises(ValueError, match="heldout"):
        i.profile_value(activation, fit, datetime.now(timezone.utc))


@pytest.mark.parametrize("field", ["source", "group", "sample", "normal_label"])
def test_anomaly_fit_rejects_source_group_identity_and_label_leakage(field):
    data = fit_request().model_dump(mode="json")
    if field == "source":
        data["heldout"][0]["evidence"]["source_id"] = data["training"][0]["evidence"]["source_id"]
    elif field == "group":
        data["heldout"][0]["group_id"] = data["training"][0]["group_id"]
    elif field == "sample":
        data["heldout"][0]["sample_id"] = data["training"][0]["sample_id"]
    else:
        data["calibration"][0]["label"] = "anomaly"
    with pytest.raises(ValidationError):
        i.Fit.model_validate(data)


def test_finite_conformal_threshold_needs_independent_groups_not_row_count():
    with pytest.raises(ValidationError, match="finite threshold"):
        fit_request(false_positive_target=.01)
    data = fit_request().model_dump(mode="json")
    data["calibration"][1]["group_id"] = data["calibration"][0]["group_id"]
    with pytest.raises(ValidationError, match="finite threshold"):
        i.Fit.model_validate(data)
    assert i.quantile_index(19, .05) == 19
    assert i.quantile_index(99, .01) == 99
    assert i.required_consents("immune.fit", {}) == ["training"]
    assert i.required_consents("immune.detect", {}) == []


@pytest.mark.parametrize("text", ['{"activity":true}', '{"activity":NaN}', '{"activity":1,"activity":0}',
    '{"wrong":0.5}', '{"activity":[0.5]}', '{"activity":1e300}', 'not JSON'])
def test_anomaly_feature_parser_rejects_ambiguous_nonfinite_or_unbound_schema(text):
    with pytest.raises(ValueError):
        i.parse_features(text, fit_request().features, require_domain=True)


def test_anomaly_group_prediction_p_values_and_out_of_domain_are_explicit():
    request = fit_request()
    fit = {"result": i.fit_model(request, *fit_arrays(request))}
    probes = i.Detect(profile_id=uuid4(), observations=[
        {"sample_id": "normal", "group_id": "normal_group", "evidence": quote(text='{"activity":0.5}')},
        {"sample_id": "far", "group_id": "far_group", "evidence": quote(text='{"activity":2}')},
    ])
    result = i.detect_scores(probes, fit, np.array([[.5], [2.]]), [False, True])
    rows = {row["group_id"]: row for row in result["groups"]}
    assert not rows["normal_group"]["flagged"] and rows["normal_group"]["calibration_rank_p_value"] == 1
    assert rows["far_group"]["flagged"] and rows["far_group"]["calibration_rank_p_value"] == .05
    assert rows["far_group"]["out_of_calibration_domain"]
    assert not rows["far_group"]["statistical_bound_applies_without_assumptions"]
    assert not result["automated_block_or_code_change"]


@pytest.mark.asyncio
async def test_geometry_snapshot_comparison_replays_sources_and_marks_declared_changes():
    ctx, q = context(), None
    q = quote(ctx)
    old = await g.perform(ctx, "geometry.curvature", graph([("a", "b", "1"), ("b", "c", "1"), ("a", "c", "1")], binding=q).model_dump(mode="json"))
    new = await g.perform(ctx, "geometry.curvature", graph([("a", "b", "1"), ("b", "c", "1")], binding=q, day=2).model_dump(mode="json"))
    result = await g.perform(ctx, "geometry.compare", {"before_id": old["record_id"], "after_id": new["record_id"],
        "same_vertex_identity_approved": True})
    assert len(result["result"]["alerts"]) == 2
    assert result["result"]["removed_edges"] == [["a", "c"]]
    assert not result["result"]["alert_is_paradigm_shift_claim"]
    assert (await g.analysis_context(ctx, result["record_id"]))["verification"]["sources_revalidated"]
    ctx.store.records[UUID(result["record_id"])]["payload"]["result"]["changes"][0]["delta"] = "0"
    with pytest.raises(ValueError, match="replay"):
        await g.analysis_context(ctx, result["record_id"])


@pytest.mark.asyncio
async def test_curvature_snapshot_comparison_rejects_noncomparable_conventions():
    ctx = context()
    q = quote(ctx)
    old = await g.perform(ctx, "geometry.curvature", graph([("a", "b", "1")], binding=q).model_dump(mode="json"))
    new = await g.perform(ctx, "geometry.curvature", graph([("a", "b", "1")], binding=q, alpha="0", day=2).model_dump(mode="json"))
    with pytest.raises(ValueError, match="conventions"):
        await g.perform(ctx, "geometry.compare", {"before_id": old["record_id"], "after_id": new["record_id"], "same_vertex_identity_approved": True})


@pytest.mark.asyncio
async def test_local_model_fixture_only_controls_transport_and_source_withdrawal_stops_publish():
    ctx = context()
    q = quote(ctx)
    async def vectors(texts):
        ctx.store.withdrawn.add(q.source_id)
        data = np.zeros((len(texts), 384))
        for n in range(len(texts)):
            data[n, n] = 1
        return data.tolist()
    ctx.models = SimpleNamespace(vectors=vectors)
    request = embedding(q, mode="local_embedding", points=[{"key": "a", "evidence": q}, {"key": "b", "evidence": q}])
    with pytest.raises(RecordUnavailable):
        await g.perform(ctx, "geometry.embed", request.model_dump(mode="json"))
    assert not ctx.store.writes


@pytest.mark.asyncio
async def test_geometry_embedding_distance_tamper_and_memory_consent():
    ctx = context()
    request = embedding(quote(ctx))
    result = await g.perform(ctx, "geometry.embed", request.model_dump(mode="json"))
    answer = await g.perform(ctx, "geometry.distance", {"embedding_id": result["record_id"], "pairs": [{"source": "origin", "target": "point"}]})
    assert answer["result"][0]["distance"] == pytest.approx(1)
    assert (await g.analysis_context(ctx, answer["record_id"]))["verification"]["deterministic_replay_matches"]
    ctx.store.records[UUID(result["record_id"])]["payload"]["result"]["distance_matrix"][0][1] = 999
    with pytest.raises(ValueError):
        await g.analysis_context(ctx, result["record_id"])
    ctx.allowed.remove("memory")
    with pytest.raises(PermissionError):
        await g.perform(ctx, "geometry.embed", request.model_dump(mode="json"))


@pytest.mark.asyncio
async def test_dictionary_archive_roundtrip_tamper_and_source_withdrawal():
    ctx = context()
    q = quote(ctx, "Read the exact declared text. "*30)
    result = await a.perform(ctx, "abstraction.compress", {"passages": [q.model_dump(mode="json")], "assumptions": ASSUMPTIONS, "owner_approved": True})
    rebuilt = await a.perform(ctx, "abstraction.reconstruct", {"archive_id": result["record_id"]})
    assert rebuilt["documents"] == [q.text]
    assert (await a.analysis_context(ctx, result["record_id"]))["verification"]["deterministic_replay_matches"]
    record = ctx.store.records[UUID(result["record_id"])]["payload"]
    original = record["result"]["saved_codec_bytes"]
    record["result"]["saved_codec_bytes"] = original+1
    with pytest.raises(ValueError):
        await a.perform(ctx, "abstraction.reconstruct", {"archive_id": result["record_id"]})
    record["result"]["saved_codec_bytes"] = original
    ctx.store.withdrawn.add(q.source_id)
    with pytest.raises(RecordUnavailable):
        await a.analysis_context(ctx, result["record_id"])


@pytest.mark.asyncio
async def test_dictionary_json_escape_expansion_cannot_publish_unreplayable_record():
    ctx = context()
    passages = [quote(ctx, "\x00"*8000).model_dump(mode="json") for _ in range(8)]
    with pytest.raises(ValueError, match="replay record"):
        await a.perform(ctx, "abstraction.compress", {"passages": passages, "assumptions": ASSUMPTIONS,
            "owner_approved": True, "max_entries": 0})
    assert not ctx.store.writes


@pytest.mark.asyncio
async def test_structural_provenance_owner_isolation_and_result_tampering():
    ctx = context()
    q = quote(ctx)
    left = await s.perform(ctx, "structural.define", structure(["a", "b"], [("a", "b")], binding=q).model_dump(mode="json"))
    right = await s.perform(ctx, "structural.define", structure(["x", "y"], [("x", "y")], binding=q).model_dump(mode="json"))
    match = await s.perform(ctx, "structural.match", {"pattern_id": left["record_id"], "target_id": right["record_id"]})
    assert match["result"]["witness_verified"]
    assert (await s.analysis_context(ctx, match["record_id"]))["verification"]["sources_revalidated"]
    ctx.store.records[UUID(match["record_id"])]["payload"]["result"]["mapping"] = {"a": "y", "b": "x"}
    with pytest.raises(ValueError):
        await s.analysis_context(ctx, match["record_id"])
    foreign = quote(ctx, owner=uuid4())
    before = len(ctx.store.gets)
    with pytest.raises(RecordUnavailable):
        await s.perform(ctx, "structural.define", structure(["a"], [], binding=foreign).model_dump(mode="json"))
    assert len(ctx.store.gets) == before


@pytest.mark.asyncio
async def test_tensor_source_roundtrip_bound_contraction_and_tamper_rejection():
    ctx = context()
    array = np.arange(8., dtype=np.float64).reshape(2, 2, 2)
    request = tensor_request(array, ctx)
    result = await t.perform(ctx, "tensor.decompose", request.model_dump(mode="json"))
    query = await t.perform(ctx, "tensor.query", {"tensor_id": result["record_id"], "mode": "sum"})
    assert query["result"]["dense_float64_reference"] == 28
    assert (await t.analysis_context(ctx, query["record_id"]))["verification"]["source_bound_numeric_replay_matches"]
    report = await t.analysis_context(ctx, result["record_id"])
    assert "cores" not in report["result"] and report["result"]["shape"] == [2, 2, 2]
    ctx.store.records[UUID(result["record_id"])]["payload"]["result"]["cores"][0][0][0][0] += .1
    with pytest.raises(ValueError, match="replay"):
        await t.perform(ctx, "tensor.query", {"tensor_id": result["record_id"], "mode": "sum"})


@pytest.mark.asyncio
async def test_tensor_source_json_text_and_source_value_revision_must_match():
    ctx = context()
    payload = {"text": "[1,2,3,4]"}
    rid = ctx.store.add("numeric.dataset", payload)
    q = Quote(source_id=rid, payload_sha256=sha(payload), pointer="/text", start=0, text=payload["text"])
    request = t.Decompose(source={"source_id": rid, "payload_sha256": sha(payload), "pointer": "/text", "evidence": q},
        shape=[2, 2], assumptions=ASSUMPTIONS, owner_approved=True)
    result = await t.perform(ctx, "tensor.decompose", request.model_dump(mode="json"))
    ctx.store.records[rid]["payload"]["text"] = "[1,2,3,5]"
    with pytest.raises(ValueError, match="digest"):
        await t.analysis_context(ctx, result["record_id"])


@pytest.mark.asyncio
async def test_anomaly_fit_activation_detection_and_expiry_fence():
    ctx = context()
    request = fit_request(ctx)
    fit = await i.perform(ctx, "immune.fit", request.model_dump(mode="json"))
    assert ctx.scopes == {"memory", "training"}
    assert fit["result"]["validation"]["activation_gate_passed"]
    profile = await i.perform(ctx, "immune.activate", {"fit_id": fit["record_id"], "fit_sha256": fit["payload_sha256"],
        "owner_approved": True, "review": ASSUMPTIONS})
    q = quote(ctx, '{"activity":0.99}')
    detection = await i.perform(ctx, "immune.detect", {"profile_id": profile["record_id"], "observations": [
        {"sample_id": "new_sample", "group_id": "new_group", "evidence": q.model_dump(mode="json")}]})
    assert detection["result"]["flagged_groups"] == 1 and detection["result"]["advisory_only"]
    evidence = await i.analysis_context(ctx, detection["record_id"])
    assert evidence["verification"]["source_bound_fit_and_calibration_replayed"]
    assert ctx.deadlines
    stored = ctx.store.records[UUID(profile["record_id"])]["payload"]
    created = datetime.now(timezone.utc)-timedelta(days=8)
    stored.update(i.profile_value(i.Activate.model_validate(stored["request"]), ctx.store.records[UUID(fit["record_id"])]["payload"], created))
    with pytest.raises(ValueError, match="expired"):
        await i.analysis_context(ctx, detection["record_id"])


@pytest.mark.asyncio
async def test_anomaly_training_consent_is_required_before_source_decryption():
    ctx = context()
    request = fit_request(ctx)
    ctx.allowed.remove("training")
    with pytest.raises(PermissionError):
        await i.perform(ctx, "immune.fit", request.model_dump(mode="json"))
    assert not ctx.store.gets and not ctx.store.writes


@pytest.mark.asyncio
async def test_anomaly_activation_requires_exact_fit_digest_and_rejects_failed_holdout():
    ctx = context()
    fit = await i.perform(ctx, "immune.fit", fit_request(ctx, normal_heldout=.99).model_dump(mode="json"))
    for digest in ("0"*64, fit["payload_sha256"]):
        with pytest.raises(ValueError):
            await i.perform(ctx, "immune.activate", {"fit_id": fit["record_id"], "fit_sha256": digest,
                "owner_approved": True, "review": ASSUMPTIONS})
    assert len(ctx.store.writes) == 1


@pytest.mark.asyncio
async def test_anomaly_tampered_calibration_and_deleted_training_ancestry_are_rejected():
    ctx = context()
    request = fit_request(ctx)
    fit = await i.perform(ctx, "immune.fit", request.model_dump(mode="json"))
    payload = ctx.store.records[UUID(fit["record_id"])]["payload"]
    original_threshold = payload["result"]["calibration"]["threshold"]
    payload["result"]["calibration"]["threshold"] = 9
    with pytest.raises(ValueError, match="replay"):
        await i.analysis_context(ctx, fit["record_id"])
    payload["result"]["calibration"]["threshold"] = original_threshold
    profile = await i.perform(ctx, "immune.activate", {"fit_id": fit["record_id"], "fit_sha256": fit["payload_sha256"],
        "owner_approved": True, "review": ASSUMPTIONS})
    ctx.store.withdrawn.add(request.training[0].evidence.source_id)
    before = len(ctx.store.gets)
    with pytest.raises(RecordUnavailable):
        await i.analysis_context(ctx, profile["record_id"])
    assert len(ctx.store.gets) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,metadata", [("exchange.cohort", {}), ("threshold.package", {}),
    ("public_source", {"encrypted_bytes": 600000})])
async def test_admission_excludes_opaque_crypto_and_oversized_sources_before_decryption(kind, metadata):
    ctx = context()
    q = quote(ctx, kind=kind, metadata=metadata)
    with pytest.raises(ValueError):
        await g.perform(ctx, "geometry.embed", embedding(q).model_dump(mode="json"))
    assert not ctx.store.gets and not ctx.store.writes


@pytest.mark.asyncio
async def test_source_changes_during_real_computation_prevent_publication(monkeypatch):
    ctx = context()
    q = quote(ctx)
    original = g.graph_curvature
    def calculate_and_withdraw(request):
        result = original(request)
        ctx.store.records[q.source_id]["payload"]["text"] = "The source changed during computation."
        return result
    monkeypatch.setattr(g, "graph_curvature", calculate_and_withdraw)
    with pytest.raises(RecordUnavailable):
        await g.perform(ctx, "geometry.curvature", graph([("a", "b", "1")], binding=q).model_dump(mode="json"))
    assert not ctx.store.writes
