"""Bounded interpretation summaries use real replayed numerical models.

Only owner/store/consent I/O uses the existing explicit geometry-memory fixture.
No model transport, provider, PostgreSQL or browser is exercised here.
"""
from datetime import datetime, timedelta, timezone
from uuid import UUID

import numpy as np
import pytest

from skylee.sovereign import geometry, immune, tensor_memory
from skylee.sovereign.documents import canonical
from skylee.sovereign.store import RecordUnavailable

from test_v5_geometry_memory import ASSUMPTIONS, context, embedding, fit_request, graph, quote, tensor_request


def all_keys(value):
    if isinstance(value, dict):
        return set(value) | {key for child in value.values() for key in all_keys(child)}
    if isinstance(value, list):
        return {key for child in value for key in all_keys(child)}
    return set()


def assert_bounded_summary(value):
    assert not {"vectors", "coordinates", "tangent", "transport", "cores", "prototypes", "detectors"} & all_keys(value)
    assert len(canonical(value)) < 16000


async def embedded(ctx):
    binding = quote(ctx)
    request = embedding(binding, curvature=4, tangent_scale=.5, boundary_radius=.4)
    result = await geometry.perform(ctx, "geometry.embed", request.model_dump(mode="json"))
    return request, result, binding


async def tensor_query(ctx, mode="contract"):
    array = np.arange(4., dtype=np.float64).reshape(2, 2)
    request = tensor_request(array, ctx, max_rank=2, relative_tolerance=1e-8)
    stored = await tensor_memory.perform(ctx, "tensor.decompose", request.model_dump(mode="json"))
    selection = {"tensor_id": stored["record_id"], "mode": mode}
    if mode == "entry": selection["indices"] = [1, 0]
    if mode == "contract": selection["weights"] = [[1, -1], [2, 3]]
    result = await tensor_memory.perform(ctx, "tensor.query", selection)
    return request, stored, result, selection


async def anomaly_records(ctx):
    request = fit_request(ctx, features=[{"name": "activity", "unit": "declared units", "lower": -1, "upper": 3}],
                          detector_radius=.17, detector_weight=.2)
    fitted = await immune.perform(ctx, "immune.fit", request.model_dump(mode="json"))
    profile = await immune.perform(ctx, "immune.activate", {"fit_id": fitted["record_id"],
        "fit_sha256": fitted["payload_sha256"], "owner_approved": True,
        "review": ASSUMPTIONS, "expires_after_days": 2})
    binding = quote(ctx, '{"activity":4}')
    detected = await immune.perform(ctx, "immune.detect", {"profile_id": profile["record_id"],
        "observations": [{"sample_id": "probe", "group_id": "probe_group", "evidence": binding.model_dump(mode="json")}]})
    return request, fitted, profile, detected


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["embedding", "distance"])
async def test_geometric_summary_preserves_curvature_projection_clipping_and_owner_assumptions(kind):
    ctx = context(); request, stored, _ = await embedded(ctx)
    if kind == "distance":
        result = await geometry.perform(ctx, "geometry.distance", {"embedding_id": stored["record_id"],
            "pairs": [{"source": "origin", "target": "point"}]})
    else:
        result = stored
    summary = await geometry.analysis_context(ctx, result["record_id"])
    parameters = summary["parameters"]
    assert parameters["curvature_parameter"] == 4 and parameters["sectional_curvature"] == -4
    assert parameters["tangent_scale"] == .5 and parameters["boundary_radius"] == .4
    assert parameters["projection"] == stored["result"]["projection"]
    assert parameters["radially_clipped_points"] == 1
    assert parameters["dimensions"] == 2 and parameters["point_count"] == 2
    assert parameters["numeric_dtype"] == "float64" and not parameters["semantic_hierarchy_verified"]
    assert not parameters["separate_embedding_frames_aligned"]
    assert summary["assumptions"] == request.assumptions
    if kind == "distance":
        assert parameters["embedding_id"] == stored["record_id"]
        assert parameters["pairs"] == [{"source": "origin", "target": "point"}]
        assert summary["result"][0]["distance"] == pytest.approx(np.arctanh(.4))
    assert summary["verification"]["deterministic_replay_matches"]
    assert_bounded_summary(summary)


@pytest.mark.asyncio
async def test_curvature_summary_carries_time_and_random_walk_conventions_without_transport_plans():
    ctx = context(); request = graph([("a", "b", "2")], binding=quote(ctx), alpha="1/3", day=3)
    result = await geometry.perform(ctx, "geometry.curvature", request.model_dump(mode="json"))
    summary = await geometry.analysis_context(ctx, result["record_id"])
    assert summary["parameters"] == {"record_id": result["record_id"],
        "observed_at": request.model_dump(mode="json")["observed_at"],
        "metric": "undirected_weighted_shortest_path", "neighbor_measure": "uniform_neighbors",
        "laziness": "1/3", "vertex_count": 2, "edge_count": 1}
    assert summary["assumptions"] == request.assumptions
    assert summary["result"]["all_transport_certificates_verified"]
    assert_bounded_summary(summary)


@pytest.mark.asyncio
async def test_comparison_summary_preserves_both_snapshot_dates_assumptions_and_alert_selection():
    ctx = context(); binding = quote(ctx)
    first = graph([("a", "b", "1"), ("b", "c", "1"), ("a", "c", "1")], binding=binding, day=1)
    second = graph([("a", "b", "1"), ("b", "c", "1")], binding=binding, day=2)
    second.assumptions = "The second synthetic graph explicitly removes one declared link."
    before = await geometry.perform(ctx, "geometry.curvature", first.model_dump(mode="json"))
    after = await geometry.perform(ctx, "geometry.curvature", second.model_dump(mode="json"))
    compared = await geometry.perform(ctx, "geometry.compare", {"before_id": before["record_id"],
        "after_id": after["record_id"], "minimum_change": "1/10", "max_alerts": 1,
        "same_vertex_identity_approved": True})
    summary = await geometry.analysis_context(ctx, compared["record_id"])
    assert summary["parameters"]["minimum_change"] == "1/10" and summary["parameters"]["max_alerts"] == 1
    for label, request, result in (("before", first, before), ("after", second, after)):
        metadata = summary["parameters"][label]
        assert metadata["record_id"] == result["record_id"]
        assert metadata["observed_at"] == request.model_dump(mode="json")["observed_at"]
        assert metadata["metric"] == request.metric and metadata["laziness"] == request.laziness
        assert metadata["neighbor_measure"] == request.neighbor_measure
        assert summary["assumptions"][label] == request.assumptions
    assert summary["result"]["assumptions_changed"]
    assert summary["result"]["alerts_omitted"] == 1
    assert summary["parameters"]["same_vertex_identity_owner_approved"]
    assert_bounded_summary(summary)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode,reference", [("entry", 2), ("sum", 6), ("contract", -10)])
async def test_tensor_query_summary_identifies_exact_operation_and_declared_model_without_cores(mode, reference):
    ctx = context(); request, tensor, result, selection = await tensor_query(ctx, mode)
    summary = await tensor_memory.analysis_context(ctx, result["record_id"])
    assert summary["request"] == tensor_memory.Query.model_validate(selection).model_dump(mode="json")
    assert summary["parameters"]["shape"] == [2, 2]
    assert summary["parameters"]["max_rank"] == 2 and summary["parameters"]["relative_tolerance"] == 1e-8
    assert summary["parameters"]["numeric_dtype"] == "float64"
    assert summary["parameters"]["tensor_sha256"] == tensor["payload_sha256"]
    assert summary["assumptions"] == request.assumptions
    assert summary["result"]["dense_float64_reference"] == reference
    assert summary["result"]["approximation"] == pytest.approx(reference)
    assert summary["result"]["dense_reference_verified"] and not summary["result"]["float64_reference_is_symbolically_exact"]
    assert_bounded_summary(summary)


@pytest.mark.asyncio
async def test_tensor_decomposition_summary_retains_error_target_and_shape_with_no_query_or_dense_array():
    ctx = context(); request, tensor, _, _ = await tensor_query(ctx)
    summary = await tensor_memory.analysis_context(ctx, tensor["record_id"])
    assert summary["request"] is None
    assert summary["parameters"]["shape"] == request.shape and summary["parameters"]["max_rank"] == request.max_rank
    assert summary["parameters"]["relative_tolerance"] == request.relative_tolerance
    assert summary["result"]["report"] == tensor["result"]["report"]
    assert_bounded_summary(summary)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["fit", "profile", "detection"])
async def test_anomaly_summaries_bind_feature_units_ranges_and_current_profile_lifetime(kind):
    ctx = context(); request, fitted, profile, detection = await anomaly_records(ctx)
    result = {"fit": fitted, "profile": profile, "detection": detection}[kind]
    summary = await immune.analysis_context(ctx, result["record_id"])
    assert summary["parameters"]["features"] == [{"name": "activity", "unit": "declared units", "lower": -1, "upper": 3}]
    assert summary["parameters"]["detector_radius"] == .17 and summary["parameters"]["detector_weight"] == .2
    assert summary["parameters"]["target_false_positive_rate"] == request.false_positive_target
    assert summary["parameters"]["calibration_group_count"] == 19
    assert summary["assumptions"] == request.assumptions
    if kind == "fit":
        assert summary["profile"] is None
        assert not summary["result"]["active_advisory_profile"]
    else:
        assert summary["profile"] == {"record_id": profile["record_id"], "created_at": profile["created_at"],
            "expires_at": profile["expires_at"], "advisory_only": True}
        assert datetime.fromisoformat(profile["expires_at"])-datetime.fromisoformat(profile["created_at"]) == timedelta(days=2)
        assert datetime.fromisoformat(profile["expires_at"]) in ctx.deadlines
    if kind == "detection":
        assert summary["result"]["groups"][0]["out_of_calibration_domain"]
        assert not summary["result"]["groups"][0]["statistical_bound_applies_without_assumptions"]
    else:
        assert not summary["result"]["calibration"]["exchangeability_verified"]
        assert not summary["result"]["validation"]["independent_external_certification"]
    assert_bounded_summary(summary)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["geometry", "tensor", "immune"])
async def test_interpretation_metadata_cannot_outlive_withdrawn_model_sources(kind):
    ctx = context()
    if kind == "geometry":
        _, stored, source = await embedded(ctx)
        result = await geometry.perform(ctx, "geometry.distance", {"embedding_id": stored["record_id"],
            "pairs": [{"source": "origin", "target": "point"}]})
        module, source_id = geometry, source.source_id
    elif kind == "tensor":
        request, _, result, _ = await tensor_query(ctx)
        module, source_id = tensor_memory, request.source.source_id
    else:
        request, _, _, result = await anomaly_records(ctx)
        module, source_id = immune, request.training[0].evidence.source_id
    ctx.store.withdrawn.add(source_id)
    with pytest.raises(RecordUnavailable):
        await module.analysis_context(ctx, result["record_id"])


@pytest.mark.asyncio
async def test_expired_profile_cannot_be_reported_as_a_live_interpretation_context():
    ctx = context(); _, fitted, profile, detection = await anomaly_records(ctx)
    stored = ctx.store.records[UUID(profile["record_id"])]["payload"]
    activation = immune.Activate.model_validate(stored["request"])
    stored.update(immune.profile_value(activation, ctx.store.records[UUID(fitted["record_id"])]["payload"],
        datetime.now(timezone.utc)-timedelta(days=3)))
    with pytest.raises(ValueError, match="expired"):
        await immune.analysis_context(ctx, detection["record_id"])
