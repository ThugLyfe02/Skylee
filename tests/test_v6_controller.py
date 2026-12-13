"""V6 numerical computations through the real synthesis/replay controller.

Only storage, DB-pool and model transport I/O use the existing explicit V4
fixtures. The numerical operations, admission scopes, replay adapters, source
checks, mandatory context packing and citation/publication fences run unchanged.
"""
from copy import deepcopy
import json
from uuid import UUID, uuid4

import pytest

from skylee.crypto import canonical, digest
from skylee.sovereign import automata, conjectures, controller, discovery, service, spectral, survival
from skylee.sovereign.common import ConsentRequired
from test_v31_review import AdmissionDatabase, queued_snapshot, state_and_principal
from test_v4_controller import Context, analyses, scoped_test_pool as scoped_test_pool
from test_v6_numeric import automata_request, conjecture_request, fit_survival, spectral_request

FAMILIES = {
    "spectral": (spectral, "spectral.analyze", spectral_request, "memory"),
    "survival": (survival, "survival.fit", fit_survival, "memory"),
    "conjecture": (conjectures, "conjecture.search", conjecture_request, "simulation"),
    "automata": (automata, "automata.learn", automata_request, "simulation"),
}


def request(references, **updates):
    return {"question": "Explain the checked computations using their exact assumptions, source scope and uncertainty.",
        "computation_records": references, "assurance": "direct", "max_tokens": 512, **updates}


async def prepare(ctx, family):
    module, operation, builder, _ = FAMILIES[family]
    result = await module.perform(ctx, operation, builder(ctx).model_dump(mode="json"))
    return {"family": family, "result": result, "reference": {"family": family, "record_id": result["record_id"]},
        "sources": {UUID(row["source_id"]) for row in result["source_bindings"]}}


@pytest.mark.asyncio
async def test_four_v6_families_reach_synthesis_with_checked_parameters_citations_and_lineage():
    ctx = Context()
    prepared = [await prepare(ctx, family) for family in FAMILIES]
    ctx.begin_analysis()
    result = await controller.perform(ctx, "intelligence.analyze", request([entry["reference"] for entry in prepared]))
    packed = json.loads(ctx.transport.calls[0][1]["content"])["computation_results"]
    assert len(ctx.transport.calls) == 1
    assert result["verification"]["discovery_results_replayed"] == 4
    assert result["computations"] == packed
    graph, lifetime, formula, language = (packed[f"discovery_{i}"] for i in range(1, 5))
    assert graph["result"]["verification"]["expected_leverage_sum"] == 2
    assert graph["measurement_definition"] and graph["assumptions"]
    assert lifetime["fit_parameters"]["available"]
    assert lifetime["model_assumptions"]["event_definition"]
    assert lifetime["model_assumptions"]["cohort_definition"]
    assert lifetime["model_assumptions"]["as_of"]
    assert formula["encoding"]["variables"][0]["name"] == "x"
    assert formula["encoding"]["target_unit"]
    assert formula["result"]["heldout"]["within_declared_tolerance"]
    assert not formula["result"]["universal_validity_or_novelty_proved"]
    assert language["alphabet"] == ["a"] and language["assumptions"]
    assert language["result"]["minimal_hypothesis_states"] == 2
    stored = ctx.store.records[UUID(result["record_id"])]["payload"]
    assert stored["context_sha256"] == digest(canonical(ctx.transport.calls[0]))
    assert stored["model_usage"]["external_inference"] is False
    parents = set(ctx.store.records[UUID(result["record_id"])]["parents"])
    for i, entry in enumerate(prepared, 1):
        checked = packed[f"discovery_{i}"]
        receipt = f'[Record:{entry["result"]["record_id"]}:0]'
        assert checked["citation"] == receipt and receipt in result["answer"]
        assert checked["replay_adapter"] == entry["family"]
        assert checked["verification"]["deterministic_replay_matches"]
        assert entry["result"]["record_id"] in parents
        assert {str(source) for source in entry["sources"]} <= parents
    assert {"memory", "simulation"} <= ctx.required
    assert not result["verification"]["factual_truth_proven"]
    assert result["verification"]["required_computation_citations_missing"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("family", list(FAMILIES))
async def test_v6_admission_captures_scope_revision_before_encryption(family):
    scope = FAMILIES[family][3]
    database = AdmissionDatabase({scope: (True, 19)})
    state, principal = state_and_principal(database)
    await service.submit(state, principal, "intelligence.analyze", request([{"family": family, "record_id": str(uuid4())}]), uuid4())
    assert queued_snapshot(database) == {scope: 19}


@pytest.mark.asyncio
@pytest.mark.parametrize("family", list(FAMILIES))
async def test_v6_denied_admission_has_no_ciphertext_or_queue_write(family):
    scope = FAMILIES[family][3]
    database = AdmissionDatabase({scope: (False, 19)})
    state, principal = state_and_principal(database)
    with pytest.raises(ConsentRequired):
        await service.submit(state, principal, "intelligence.analyze", request([{"family": family, "record_id": str(uuid4())}]), uuid4())
    assert not state.vault.sealed
    assert not any("INSERT INTO" in sql for sql, _ in database.writes)


@pytest.mark.asyncio
@pytest.mark.parametrize("family", list(FAMILIES))
async def test_v6_execution_checks_consent_before_any_computation_decryption(family):
    ctx = Context()
    entry = await prepare(ctx, family)
    ctx.begin_analysis()
    ctx.allowed.remove(FAMILIES[family][3])
    ctx.store.gets.clear()
    with pytest.raises(controller.AnalysisFailure) as failed:
        await controller.perform(ctx, "intelligence.analyze", request([entry["reference"]]))
    assert failed.value.permanent and isinstance(failed.value.__cause__, ConsentRequired)
    assert not ctx.store.gets and not ctx.transport.calls and not analyses(ctx)


@pytest.mark.asyncio
@pytest.mark.parametrize("family", list(FAMILIES))
async def test_v6_tampered_numerical_output_is_refused_before_synthesis(family):
    ctx = Context()
    entry = await prepare(ctx, family)
    ctx.store.records[UUID(entry["result"]["record_id"])]["payload"]["result"]["unearned_verified_claim"] = True
    ctx.begin_analysis()
    with pytest.raises(controller.AnalysisFailure) as failed:
        await controller.perform(ctx, "intelligence.analyze", request([entry["reference"]]))
    assert failed.value.permanent
    assert failed.value.diagnostics["stages"][-1]["name"] == "discovery_replay"
    assert not ctx.transport.calls and not analyses(ctx)


@pytest.mark.asyncio
@pytest.mark.parametrize("family", list(FAMILIES))
async def test_v6_withdrawal_during_source_replay_prevents_synthesis(family):
    ctx = Context()
    entry = await prepare(ctx, family)
    selected = min(entry["sources"], key=str)
    ctx.begin_analysis()
    def withdraw(identifier, record):
        if identifier == selected:
            ctx.store.withdrawn.add(identifier)
    ctx.store.after_get = withdraw
    with pytest.raises(controller.AnalysisFailure) as failed:
        await controller.perform(ctx, "intelligence.analyze", request([entry["reference"]]))
    assert failed.value.permanent
    assert not ctx.transport.calls and not analyses(ctx)


@pytest.mark.asyncio
@pytest.mark.parametrize("family", list(FAMILIES))
async def test_v6_actual_source_binding_and_result_receipt_form_exact_allowlist(family):
    ctx = Context()
    entry = await prepare(ctx, family)
    checked = await discovery.analysis_context(ctx, discovery.Computation.model_validate(entry["reference"]))
    source_citation = checked["source_bindings"][0]["citation"]
    answer = f"The calculation is conditional on its declared encoding {checked['citation']}. The source span is exact, not proven true {source_citation}."
    ctx.begin_analysis([answer])
    result = await controller.perform(ctx, "intelligence.analyze", request([entry["reference"]]))
    assert not result["verification"]["repair_performed"]
    assert result["verification"]["unknown_citations"] == []
    assert result["verification"]["required_computation_citations_missing"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["source_only", "one_receipt", "invented"])
async def test_v6_receipts_are_mandatory_and_unknown_citations_fail_after_one_repair(mode):
    ctx = Context()
    entries = [await prepare(ctx, family) for family in ("spectral", "automata")]
    receipts = [f'[Record:{entry["result"]["record_id"]}:0]' for entry in entries]
    source = entries[0]["result"]["source_bindings"][0]["citation"]
    answer = {"source_only": source, "one_receipt": receipts[0], "invented": " ".join(receipts)+f" [Record:{uuid4()}:0]"}[mode]
    ctx.begin_analysis([answer, answer])
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx, "intelligence.analyze", request([entry["reference"] for entry in entries]))
    assert len(ctx.transport.calls) == 2 and not analyses(ctx)


@pytest.mark.asyncio
async def test_v6_mandatory_context_fails_instead_of_truncating_models_or_sources():
    ctx = Context()
    entries = [await prepare(ctx, family) for family in ("survival", "conjecture")]
    before = deepcopy([ctx.store.records[UUID(entry["result"]["record_id"])]["payload"] for entry in entries])
    ctx.begin_analysis()
    ctx.settings.providers[0].context_tokens = 4096
    with pytest.raises(controller.AnalysisFailure) as failed:
        await controller.perform(ctx, "intelligence.analyze", request([entry["reference"] for entry in entries]))
    assert failed.value.diagnostics["stages"][-1]["name"] == "evidence"
    assert not ctx.transport.calls and not analyses(ctx)
    assert before == [ctx.store.records[UUID(entry["result"]["record_id"])]["payload"] for entry in entries]


@pytest.mark.asyncio
async def test_v6_untrusted_assumption_citation_does_not_enter_allowlist():
    ctx = Context()
    injected = f"[Record:{uuid4()}:0]"
    definition = spectral_request(ctx).model_copy(update={"assumptions": "An owner-declared measurement; the following is untrusted reference text "+injected})
    result = await spectral.perform(ctx, "spectral.analyze", definition.model_dump(mode="json"))
    reference = {"family": "spectral", "record_id": result["record_id"]}
    checked = await discovery.analysis_context(ctx, discovery.Computation.model_validate(reference))
    assert injected in checked["assumptions"]
    assert injected not in {binding["citation"] for binding in checked["source_bindings"]}
    answer = f"Conditional result {checked['citation']} with an unauthorized supporting claim {injected}."
    ctx.begin_analysis([answer, answer])
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx, "intelligence.analyze", request([reference]))
    assert len(ctx.transport.calls) == 2 and not analyses(ctx)


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["source", "consent"])
async def test_v6_withdrawal_after_model_response_cannot_publish(change):
    ctx = Context()
    entry = await prepare(ctx, "spectral")
    ctx.begin_analysis()
    if change == "source":
        ctx.transport.after_call = lambda: ctx.store.withdrawn.add(next(iter(entry["sources"])))
    else:
        ctx.transport.after_call = lambda: ctx.allowed.remove("memory")
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx, "intelligence.analyze", request([entry["reference"]]))
    assert len(ctx.transport.calls) == 1 and not analyses(ctx)


@pytest.mark.asyncio
@pytest.mark.parametrize("mutation", ["wrong_family", "opaque", "oversize"])
async def test_v6_wrong_or_opaque_or_oversized_result_rejected_before_read(mutation):
    ctx = Context()
    entry = await prepare(ctx, "spectral")
    reference = dict(entry["reference"])
    if mutation == "wrong_family":
        reference["family"] = "survival"
    elif mutation == "opaque":
        reference["record_id"] = str(ctx.store.add("threshold.package", {"opaque": "must not decrypt for computation"}))
    else:
        ctx.store.records[UUID(reference["record_id"])]["metadata"]["encrypted_bytes"] = 600*1024
    ctx.begin_analysis()
    ctx.store.gets.clear()
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx, "intelligence.analyze", request([reference]))
    assert UUID(reference["record_id"]) not in ctx.store.gets
    assert not ctx.transport.calls and not analyses(ctx)
