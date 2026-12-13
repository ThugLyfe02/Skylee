"""V5 whole-computation controller integration using real replay/math helpers.

The existing V4 fixture substitutes only store, identity, database-pool and model
transport I/O. Discovery, typed admission, consent fences, replay, context packing,
citations and publication logic execute their production implementations.
"""
from __future__ import annotations

from copy import deepcopy
import json
from uuid import UUID, uuid4

import numpy as np
import pytest
from pydantic import ValidationError

from skylee.crypto import canonical, digest
from skylee.sovereign import artifact_apps, belief_design, controller, discovery, goal_planning, service
from skylee.sovereign import geometry, immune, structural, tensor_memory
from skylee.sovereign.common import BudgetRouter, ConsentRequired, ServiceContext

from test_v31_review import AdmissionDatabase, queued_snapshot, state_and_principal
from test_v4_controller import Context, analyses, scoped_test_pool as scoped_test_pool
from test_v5_decision import approval, belief_model, quote
from test_v5_workflow_review import artifact_definition, goal_definition, goal_request
from test_v5_geometry_memory import embedding, fit_request, structure, tensor_request


SCOPES = {"artifact": "artifact_execution", "goal": "memory", "belief": "simulation"}


def analysis_request(references, **updates):
    return {"question": "Explain the declared computation, its assumptions and the limits of its evidence.",
        "computation_records": references, "assurance": "direct", "max_tokens": 512, **updates}


async def prepared(ctx, family):
    ctx.allowed.add("artifact_execution")
    binding = quote(ctx, text="A synthetic approved source states the assumptions; it does not establish empirical validity.")
    if family == "artifact":
        defined = await artifact_apps.perform(ctx, "artifact.compile", artifact_definition(binding))
        request = {"artifact_id": defined["record_id"], "artifact_sha256": defined["artifact_sha256"], "values": {"x": .5}}
        result = await artifact_apps.perform(ctx, "artifact.evaluate", request)
    elif family == "goal":
        defined = await goal_planning.perform(ctx, "goal.define", goal_definition(binding))
        request = goal_request(ctx, model_id=defined["record_id"], model_sha256=defined["model_sha256"])
        result = await goal_planning.perform(ctx, "goal.infer", request)
    else:
        defined = await belief_design.perform(ctx, "belief.define", {**approval(binding), "model": belief_model()})
        request = {"model_id": defined["record_id"], "model_sha256": defined["payload_sha256"], "horizon": 2}
        result = await belief_design.perform(ctx, "belief.plan", request)
    return {"family": family, "defined": defined, "result": result, "source": binding,
            "reference": {"family": family, "record_id": result["record_id"]}}


@pytest.mark.asyncio
async def test_mixed_computations_replay_full_models_and_retain_citations_lineage_and_accounting():
    ctx = Context()
    entries = [await prepared(ctx, family) for family in ("artifact", "goal", "belief")]
    ctx.begin_analysis()
    result = await controller.perform(ctx, "intelligence.analyze", analysis_request([row["reference"] for row in entries]))
    packed = json.loads(ctx.transport.calls[0][1]["content"])["computation_results"]
    assert len(packed) == 3 and result["verification"]["discovery_results_replayed"] == 3
    assert result["computations"] == packed
    artifact, goal, belief = (packed[f"discovery_{i}"] for i in (1, 2, 3))
    artifact_model = ctx.store.records[UUID(entries[0]["defined"]["record_id"])]["payload"]["spec"]
    goal_model = ctx.store.records[UUID(entries[1]["defined"]["record_id"])]["payload"]["definition"]
    assert artifact["model"] == artifact_model
    assert artifact["model"]["inputs"][0]["minimum"] == -2
    assert artifact["model"]["inputs"][0]["distribution"] == "fixed"
    assert artifact["model"]["inputs"][0]["assumption"]
    assert artifact["result"]["outputs"] == {"total": 2.5, "derived": 1.25}
    assert artifact["arithmetic_replayed"] and not artifact["source_truth_verified"]
    assert goal["model"] == goal_model and goal["model"]["horizon"] == 1
    assert goal["model"]["transitions"] and goal["model"]["rationality"] == 1
    assert not goal["result"]["true_personal_intent_established"]
    assert belief["model"] == belief_model() and belief["deterministic_replay_verified"]
    assert belief["result"]["expected_discounted_utility"] == "7/5"
    for index, row in enumerate(entries, 1):
        computation = packed[f"discovery_{index}"]
        assert computation["replay_adapter"] == row["family"]
        assert computation["citation"] == f'[Record:{row["result"]["record_id"]}:0]'
        assert computation["citation"] in result["answer"]
        assert computation["request"] and computation["source_bindings"]
        assert any(x["source_id"] == str(row["source"].source_id) for x in computation["source_bindings"])
    stored = ctx.store.records[UUID(result["record_id"])]
    required_parents = {str(row["source"].source_id) for row in entries}
    required_parents |= {row[key]["record_id"] for row in entries for key in ("defined", "result")}
    assert required_parents <= set(stored["parents"])
    assert stored["payload"]["computations"] == packed
    assert stored["payload"]["context_sha256"] == digest(canonical(ctx.transport.calls[0]))
    assert stored["payload"]["model_usage"]["calls_observed"] == 1
    assert stored["payload"]["model_usage"]["external_inference"] is False
    assert {"artifact_execution", "memory", "simulation"} <= ctx.required
    assert result["verification"]["required_computation_citations_missing"] == []
    assert not result["verification"]["factual_truth_proven"]


@pytest.mark.asyncio
@pytest.mark.parametrize("families,expected", [
    (["artifact"], {"artifact_execution": 13}),
    (["goal"], {"memory": 7}),
    (["belief"], {"simulation": 11}),
    (["artifact", "goal", "belief"], {"artifact_execution": 13, "memory": 7, "simulation": 11}),
])
async def test_actual_registry_admission_captures_discovery_scope_revisions(families, expected):
    database = AdmissionDatabase({"artifact_execution": (True, 13), "memory": (True, 7), "simulation": (True, 11)})
    state, principal = state_and_principal(database)
    request = analysis_request([{"family": family, "record_id": str(uuid4())} for family in families])
    assert service.registry()["intelligence.analyze"][0] is controller
    await service.submit(state, principal, "intelligence.analyze", request, uuid4())
    assert queued_snapshot(database) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["artifact", "goal", "belief"])
async def test_discovery_scope_denial_prevents_admission_sealing_and_queue_writes(family):
    database = AdmissionDatabase({SCOPES[family]: (False, 8)})
    state, principal = state_and_principal(database)
    with pytest.raises(ConsentRequired):
        await service.submit(state, principal, "intelligence.analyze",
            analysis_request([{"family": family, "record_id": str(uuid4())}]), uuid4())
    assert not state.vault.sealed
    assert not any("INSERT INTO" in sql for sql, _ in database.writes)


@pytest.mark.asyncio
async def test_discovery_admission_revision_cannot_be_rebound_after_reenable():
    database = AdmissionDatabase({"artifact_execution": (True, 13)})
    state, principal = state_and_principal(database)
    await service.submit(state, principal, "intelligence.analyze",
        analysis_request([{"family": "artifact", "record_id": str(uuid4())}]), uuid4())
    snapshot = dict(queued_snapshot(database))
    database.consents["artifact_execution"] = (True, 15)
    ctx = ServiceContext(principal.tenant, principal.user, state.settings, None,
        BudgetRouter(None), state.vault, database, None, consent_snapshot=snapshot)
    with pytest.raises(ConsentRequired):
        await ctx.fence(database)
    with pytest.raises(ConsentRequired):
        await ctx.require_consent("artifact_execution")


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["artifact", "goal", "belief"])
async def test_execution_denies_current_scope_before_decrypting_computation(family):
    ctx = Context(); entry = await prepared(ctx, family)
    ctx.begin_analysis(); ctx.allowed.remove(SCOPES[family]); ctx.store.gets.clear()
    with pytest.raises(controller.AnalysisFailure) as failure:
        await controller.perform(ctx, "intelligence.analyze", analysis_request([entry["reference"]]))
    assert failure.value.permanent and isinstance(failure.value.__cause__, ConsentRequired)
    assert not ctx.store.gets and not ctx.transport.calls and not analyses(ctx)


@pytest.mark.asyncio
@pytest.mark.parametrize("invalid", ["wrong_family", "definition", "opaque"])
async def test_discovery_rejects_wrong_family_or_record_kind_before_decryption(invalid):
    ctx = Context(); entry = await prepared(ctx, "artifact")
    reference = dict(entry["reference"])
    if invalid == "wrong_family":
        reference["family"] = "goal"
    elif invalid == "definition":
        reference["record_id"] = entry["defined"]["record_id"]
    else:
        reference["record_id"] = str(ctx.store.add("exchange.cohort", {"opaque": "not language-model evidence"}))
    ctx.begin_analysis(); ctx.store.gets.clear()
    with pytest.raises(controller.AnalysisFailure) as failure:
        await controller.perform(ctx, "intelligence.analyze", analysis_request([reference]))
    assert failure.value.permanent
    assert failure.value.diagnostics["stages"][-1]["name"] == "discovery_replay"
    assert UUID(reference["record_id"]) not in ctx.store.gets
    assert not ctx.transport.calls and not analyses(ctx)


def test_discovery_reference_allowlist_and_bounded_distinct_analysis_roles():
    identifier = str(uuid4())
    with pytest.raises(ValidationError):
        discovery.Computation(record_id=identifier, family="__import__('os')")
    reference = {"family": "artifact", "record_id": identifier}
    for request in [analysis_request([reference, {**reference, "family": "goal"}]),
                    analysis_request([reference], source_ids=[identifier]),
                    analysis_request([{"family": "artifact", "record_id": str(uuid4())} for _ in range(5)])]:
        with pytest.raises(ValidationError):
            controller.Analyze.model_validate(request)


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["artifact", "goal", "belief"])
async def test_source_withdrawal_during_whole_result_replay_prevents_synthesis(family):
    ctx = Context(); entry = await prepared(ctx, family)
    ctx.begin_analysis(); seen = []
    def withdraw(identifier, record):
        if identifier == entry["source"].source_id:
            seen.append(identifier)
            ctx.store.withdrawn.add(identifier)
    ctx.store.after_get = withdraw
    with pytest.raises(controller.AnalysisFailure) as failure:
        await controller.perform(ctx, "intelligence.analyze", analysis_request([entry["reference"]]))
    assert failure.value.permanent and seen
    assert not ctx.transport.calls and not analyses(ctx)


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["artifact", "goal", "belief"])
async def test_tampered_stored_arithmetic_cannot_become_checked_context(family):
    ctx = Context(); entry = await prepared(ctx, family)
    payload = ctx.store.records[UUID(entry["result"]["record_id"])]["payload"]
    if family == "artifact": payload["result"]["outputs"]["total"] += 1
    elif family == "goal": payload["result"]["posterior"][0]["probability"] += .1
    else: payload["result"]["expected_discounted_utility"] = "999"
    ctx.begin_analysis()
    with pytest.raises(controller.AnalysisFailure) as failure:
        await controller.perform(ctx, "intelligence.analyze", analysis_request([entry["reference"]]))
    assert failure.value.permanent
    assert not ctx.transport.calls and not analyses(ctx)


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["artifact", "belief"])
async def test_changed_source_payload_hash_prevents_a_previously_checked_result_from_entering_synthesis(family):
    ctx = Context(); entry = await prepared(ctx, family)
    source = ctx.store.records[entry["source"].source_id]["payload"]
    source["text"] = source["text"].replace("synthetic", "different")
    ctx.begin_analysis()
    with pytest.raises(controller.AnalysisFailure) as failure:
        await controller.perform(ctx, "intelligence.analyze", analysis_request([entry["reference"]]))
    assert failure.value.permanent and "digest mismatch" in str(failure.value.__cause__)
    assert not ctx.transport.calls and not analyses(ctx)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure_mode", ["source", "consent"])
async def test_withdrawal_during_synthesis_cannot_publish_a_discovery_analysis(failure_mode):
    ctx = Context(); entry = await prepared(ctx, "artifact")
    ctx.begin_analysis()
    if failure_mode == "source":
        ctx.transport.after_call = lambda: ctx.store.withdrawn.add(entry["source"].source_id)
    else:
        ctx.transport.after_call = lambda: ctx.allowed.remove("artifact_execution")
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx, "intelligence.analyze", analysis_request([entry["reference"]]))
    assert len(ctx.transport.calls) == 1 and not analyses(ctx)


@pytest.mark.asyncio
async def test_complete_model_is_mandatory_and_cannot_be_truncated_for_small_provider_context():
    ctx = Context(); entries = [await prepared(ctx, family) for family in ("artifact", "goal")]
    ctx.begin_analysis(); ctx.settings.providers[0].context_tokens = 4096
    original = deepcopy([ctx.store.records[UUID(row["result"]["record_id"])]["payload"] for row in entries])
    with pytest.raises(controller.AnalysisFailure) as failure:
        await controller.perform(ctx, "intelligence.analyze", analysis_request([row["reference"] for row in entries]))
    assert failure.value.diagnostics["stages"][-1]["name"] == "evidence"
    assert not ctx.transport.calls and not analyses(ctx)
    assert original == [ctx.store.records[UUID(row["result"]["record_id"])]["payload"] for row in entries]


@pytest.mark.asyncio
async def test_oversized_discovery_record_is_refused_before_payload_decryption():
    ctx = Context(); entry = await prepared(ctx, "artifact")
    identifier = UUID(entry["result"]["record_id"])
    ctx.store.records[identifier]["metadata"]["encrypted_bytes"] = 600*1024
    ctx.begin_analysis(); ctx.store.gets.clear()
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx, "intelligence.analyze", analysis_request([entry["reference"]]))
    assert identifier not in ctx.store.gets and not ctx.transport.calls and not analyses(ctx)


@pytest.mark.asyncio
@pytest.mark.parametrize("answer_mode", ["source_only", "one_result_only", "invented_source"])
async def test_each_computation_receipt_is_required_and_unknown_citations_fail_after_one_repair(answer_mode):
    ctx = Context(); entries = [await prepared(ctx, family) for family in ("artifact", "goal")]
    source_binding = ctx.store.records[UUID(entries[0]["defined"]["record_id"])]["payload"]["spec"]["source_bindings"][0]
    receipts = [f'[Record:{row["result"]["record_id"]}:0]' for row in entries]
    if answer_mode == "source_only": answer = "This quotes only a premise "+source_binding["citation"]
    elif answer_mode == "one_result_only": answer = "This cites only the first computation "+receipts[0]
    else: answer = " ".join(receipts)+f" with fabricated evidence [Record:{uuid4()}:madeup]."
    ctx.begin_analysis([answer, answer])
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx, "intelligence.analyze", analysis_request([row["reference"] for row in entries]))
    assert len(ctx.transport.calls) == 2 and not analyses(ctx)


@pytest.mark.asyncio
async def test_bound_source_citations_are_allowed_in_addition_to_the_mandatory_computation_receipt():
    ctx = Context(); entry = await prepared(ctx, "artifact")
    source_binding = ctx.store.records[UUID(entry["defined"]["record_id"])]["payload"]["spec"]["source_bindings"][0]
    receipt = f'[Record:{entry["result"]["record_id"]}:0]'
    answer = f"The arithmetic follows from this explicit model {receipt}. Its source assertion remains conditional {source_binding['citation']}."
    ctx.begin_analysis([answer])
    result = await controller.perform(ctx, "intelligence.analyze", analysis_request([entry["reference"]]))
    assert len(ctx.transport.calls) == 1 and not result["verification"]["repair_performed"]
    assert result["verification"]["unknown_citations"] == []
    assert result["verification"]["required_computation_citations_missing"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["geometry", "tensor", "structural", "immune"])
async def test_reverified_summary_adapter_citations_are_accepted_without_relaxing_receipts(family):
    ctx = Context(); ctx.allowed.add("training")
    binding = quote(ctx)
    if family == "geometry":
        value = await geometry.perform(ctx, "geometry.embed", embedding(binding).model_dump(mode="json"))
    elif family == "tensor":
        tensor = await tensor_memory.perform(ctx, "tensor.decompose", tensor_request(np.arange(4.0).reshape(2, 2), ctx).model_dump(mode="json"))
        value = await tensor_memory.perform(ctx, "tensor.query", {"tensor_id": tensor["record_id"], "mode": "sum"})
    elif family == "structural":
        left = await structural.perform(ctx, "structural.define", structure(["a", "b"], [("a", "b")], binding=binding).model_dump(mode="json"))
        right = await structural.perform(ctx, "structural.define", structure(["x", "y"], [("x", "y")], binding=binding).model_dump(mode="json"))
        value = await structural.perform(ctx, "structural.match", {"pattern_id": left["record_id"], "target_id": right["record_id"], "mode": "isomorphism"})
    else:
        value = await immune.perform(ctx, "immune.fit", fit_request(ctx).model_dump(mode="json"))
    reference = {"family": family, "record_id": value["record_id"]}
    checked = await discovery.analysis_context(ctx, discovery.Computation.model_validate(reference))
    assert checked["citations"]
    answer = "The checked computation applies to its stated assumptions " + checked["citation"] + " " + checked["citations"][0]
    ctx.begin_analysis([answer])
    result = await controller.perform(ctx, "intelligence.analyze", analysis_request([reference]))
    assert len(ctx.transport.calls) == 1 and not result["verification"]["repair_performed"]
    assert result["verification"]["unknown_citations"] == []
    assert result["verification"]["required_computation_citations_missing"] == []


@pytest.mark.asyncio
async def test_arbitrary_citation_in_numerical_summary_assumptions_does_not_gain_authority():
    ctx = Context(); invented = f"[Record:{uuid4()}:0]"
    definition = embedding(quote(ctx), assumptions="Approved synthetic coordinates; untrusted embedded reference " + invented)
    value = await geometry.perform(ctx, "geometry.embed", definition.model_dump(mode="json"))
    reference = {"family": "geometry", "record_id": value["record_id"]}
    checked = await discovery.analysis_context(ctx, discovery.Computation.model_validate(reference))
    assert invented in checked["result"]["assumptions"] and invented not in checked["citations"]
    answer = checked["citation"] + " " + checked["citations"][0] + " " + invented
    ctx.begin_analysis([answer, answer])
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx, "intelligence.analyze", analysis_request([reference]))
    assert len(ctx.transport.calls) == 2 and not analyses(ctx)
