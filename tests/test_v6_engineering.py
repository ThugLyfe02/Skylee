"""Real finite algorithms/parsers, with explicit owner/consent/storage IO fixtures.

No production infrastructure, law, patent novelty or physical hardware is
qualified by these tests. Oracles check finite supplied models and file formats.
"""
from copy import deepcopy
from datetime import date
from fractions import Fraction
from itertools import product
import base64
import hashlib
import io
import json
import random
import struct
from uuid import UUID, uuid4
from xml.etree import ElementTree
import zipfile

from pydantic import ValidationError
import pytest

from skylee.sovereign import chaos as c, hardware as h, prior_art as p, probes as q, structuring as s
from skylee.sovereign.frontier_common import sha
from skylee.sovereign.store import RecordUnavailable
from test_v5_decision import approval, context, quote


def selected(identifier=None, digest=None):
    return {"model_id": str(identifier or uuid4()), "model_sha256": digest or "0"*64}


def probe_request(ctx):
    return {**approval(quote(ctx)), "title": "Owned resilience exercise", "recipient_reference": "review-team",
            "exercise_purpose": "Review the supplied synthetic recovery assertion in a controlled exercise.",
            "questions": [{"key": "restore", "question": "Which restore evidence supports this claim?", "source_index": 0,
                           "requested_evidence": "A signed test report for the declared revision."}],
            "controlled_exercise_authorized": True, "visible_notice_accepted": True}


def prior_request(ctx):
    original, reference = quote(ctx, "A source-grounded pump with a valve."), quote(ctx, "A prior pump is described here.")
    return {**approval(original), "sources": [original.model_dump(mode="json"), reference.model_dump(mode="json")],
            "title": "Declared pump claim review", "cutoff": "2025-01-01",
            "elements": [{"id": "pump", "text": "a pump", "source_index": 0}, {"id": "valve", "text": "a valve", "source_index": 0}],
            "claims": [{"id": "base", "preamble": "A machine", "elements": ["pump"]},
                       {"id": "dependent", "preamble": "The machine", "elements": ["valve"], "depends_on": "base"}],
            "references": [{"id": "old", "publication_id": "SYNTHETIC-2024", "public_url": "https://example.org/publication",
                            "published_on": "2024-01-01", "source_indices": [1], "public_source_confirmed": True}]}


def mapping(request, element="pump", reference="old"):
    return {"element_id": element, "reference_id": reference, "relation": "reviewed_support",
            "evidence": request["sources"][1], "rationale": "Explicit synthetic reviewer mapping; entailment remains unverified.", "owner_reviewed": True}


def chaos_request(ctx=None, *, deduplicate=False, volatile=False):
    ctx = ctx or context()
    return {**approval(quote(ctx)), "title": "Synthetic at-most-once application model",
            "machines": [{"id": "ledger", "variables": [{"name": "applied", "minimum": 0, "maximum": 10,
                                                            "initial": 0, "durable": not volatile}],
                          "handlers": [{"event": "charge", "when": [{"left": "applied", "relation": "eq", "right": "0"}] if deduplicate else [],
                                        "assign": {"applied": "applied+1"}, "emit": []}]}],
            "initial_messages": [{"target": "ledger", "event": "charge", "value": 1, "at_tick": 1}],
            "invariants": [{"id": "atmostonce", "left": "ledger_applied", "relation": "le", "right": "1",
                            "interpretation": "One synthetic transaction must apply at most once."}],
            "terminal_conditions": [{"id": "completed", "left": "ledger_applied", "relation": "eq", "right": "1",
                                     "interpretation": "The single synthetic transaction must eventually apply."}]}


def fault(kind="duplicate", **changes):
    return {"id": kind, "kind": kind, "target": "ledger", "start_tick": 1, "end_tick": 1, **changes}


def run_request(**changes):
    return c.Run.model_validate({**selected(), "seeds": [17], "faults": [fault()], "horizon_ticks": 10, **changes})


def option(identifier, cost, risk, substance=1):
    return {"id": identifier, "jurisdiction": "synthetic-"+identifier, "description": "Explicit synthetic role option",
            "annual_cost": str(cost), "risk_units": risk, "substance_units": substance, "capabilities": ["reviewed"],
            "effective_from": "2024-01-01", "effective_until": "2026-12-31", "source_indices": [0]}


def structuring_request(ctx=None):
    ctx = ctx or context()
    return {**approval(quote(ctx)), "title": "Synthetic finite corporate configuration", "cost_unit": "synthetic units",
            "risk_unit_interpretation": "Ordinal owner-declared scenario penalty, not a probability.",
            "substance_unit_interpretation": "Owner-declared operational capacity requirement.", "source_review_on": "2025-01-01",
            "options": [option("a", 4, 1, 3), option("b", 8, 0, 1), option("c", 5, 3, 4)],
            "roles": [{"id": "hold", "description": "Declared holding role", "options": ["a", "b", "c"], "requires_capabilities": ["reviewed"]},
                      {"id": "op", "description": "Declared operating role", "options": ["a", "b", "c"], "requires_capabilities": ["reviewed"]}]}


def hardware_request(**changes):
    return h.Parse.model_validate({"file_id": uuid4(), "file_sha256": "0"*64, "format": "bom_csv", **changes})


def analysis_request(**changes):
    return h.Analyze.model_validate({"parsing_id": uuid4(), "parsing_sha256": "0"*64, "as_of": "2025-01-01",
                                    "owner_approved": True, "assumptions": "Synthetic supply routes and sequential assembly dependencies only.", **changes})


BOM = b"part,quantity,supplier,country,lead_days,unit_cost,depends_on\nchip,2,one,US,14,1.25,\nchip,2,two,GB,21,1.00,\nboard,1,three,DE,4,10,chip\n"


def file_fixture(ctx, data, mime="application/octet-stream"):
    digest = hashlib.sha256(data).hexdigest()
    rid = ctx.store.add("source.file", {"source": "binary test fixture"}, metadata={"size_bytes": len(data), "sha256": digest, "mime_type": mime})
    async def file_bytes(identifier):
        assert UUID(str(identifier)) == rid
        ctx.store.live(rid)
        return data
    ctx.file_bytes = file_bytes
    return rid, digest


@pytest.mark.asyncio
async def test_probe_artifact_has_visible_marker_no_external_relationships_and_exact_replay():
    ctx = context()
    prepared = await q.perform(ctx, "probe.prepare", probe_request(ctx))
    assert "CONTROLLED EXERCISE" in prepared["text"] and "[SKYLEE-EXERCISE:" in prepared["text"]
    assert not prepared["sent"] and not prepared["scope"]["network_callbacks"]
    artifact = base64.b64decode(prepared["artifacts"][0]["content_base64"])
    with zipfile.ZipFile(io.BytesIO(artifact)) as package:
        assert set(package.namelist()) == {"[Content_Types].xml", "_rels/.rels", "word/document.xml"}
        for path in package.namelist():
            assert b'TargetMode="External"' not in package.read(path)
            ElementTree.fromstring(package.read(path))
    observation = quote(ctx, prepared["text"])
    inspected = await q.perform(ctx, "probe.inspect", {"preparation_id": prepared["record_id"], "preparation_sha256": prepared["payload_sha256"],
                                                       "observed_document": observation.model_dump(mode="json"), "owned_or_authorized_observation": True})
    assert inspected["marker_occurrences"] == 1 and inspected["exact_complete_document"]
    assert not inspected["scope"]["recipient_identity_or_intent_proven"]


@pytest.mark.parametrize("field", ["owner_approved", "controlled_exercise_authorized", "visible_notice_accepted"])
def test_probe_authorization_is_explicit(field):
    request = probe_request(context())
    request[field] = False
    with pytest.raises(ValidationError): q.Prepare.model_validate(request)


def test_probe_xml_escapes_untrusted_text_and_rejects_controls():
    data = q.docx("Question <tag> & literal text")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        raw = archive.read("word/document.xml")
        assert b"&lt;tag&gt;" in raw
        assert "<tag> &" in "".join(ElementTree.fromstring(raw).itertext())
    with pytest.raises(ValueError): q.docx("Unsafe\x00document")


@pytest.mark.asyncio
async def test_probe_rejects_cross_owner_and_mutated_preparation():
    ctx = context()
    request = probe_request(ctx)
    source_id = UUID(request["sources"][0]["source_id"])
    ctx.store.records[source_id]["owner"] = uuid4()
    with pytest.raises(RecordUnavailable): await q.perform(ctx, "probe.prepare", request)
    ctx.store.records[source_id]["owner"] = ctx.owner
    prepared = await q.perform(ctx, "probe.prepare", request)
    ctx.store.records[UUID(prepared["record_id"])]["payload"]["text"] += "tamper"
    with pytest.raises(ValueError, match="digest"):
        await q.perform(ctx, "probe.inspect", {"preparation_id": prepared["record_id"], "preparation_sha256": prepared["payload_sha256"],
                                              "observed_document": quote(ctx).model_dump(mode="json"), "owned_or_authorized_observation": True})


def test_prior_matrix_inherits_elements_and_never_combines_publications_as_single_reference():
    raw = prior_request(context())
    raw["references"].append({**raw["references"][0], "id": "second", "publication_id": "SYNTHETIC-SECOND"})
    model = p.Define.model_validate(raw)
    request = p.Matrix(corpus_id=uuid4(), corpus_sha256="0"*64, mappings=[mapping(raw), mapping(raw, "valve", "second")])
    result = p.matrix_result(model, request)
    child = result["claims"][1]
    assert child["inherited_elements"] == ["pump", "valve"]
    assert child["elements_without_reviewed_prior_support"] == []
    assert not any(r["complete_reviewed_element_coverage"] for r in child["references"])
    assert not result["scope"]["novelty_or_patentability_proven"]


def test_prior_future_reference_cannot_supply_prior_cutoff_coverage():
    raw = prior_request(context())
    raw["references"][0]["published_on"] = "2025-01-02"
    result = p.matrix_result(p.Define.model_validate(raw), p.Matrix(corpus_id=uuid4(), corpus_sha256="0"*64, mappings=[mapping(raw)]))
    assert result["claims"][0]["elements_without_reviewed_prior_support"] == ["pump"]
    assert not result["claims"][0]["references"][0]["dated_complete_coverage_candidate"]


@pytest.mark.parametrize("mutation", ["cycle", "missing", "duplicate", "private"])
def test_prior_invalid_corpus_rejected(mutation):
    raw = prior_request(context())
    if mutation == "cycle": raw["claims"][0]["depends_on"] = "dependent"
    elif mutation == "missing": raw["claims"][0]["elements"] = ["undefined"]
    elif mutation == "duplicate": raw["elements"].append(raw["elements"][0])
    else: raw["references"][0]["public_source_confirmed"] = False
    with pytest.raises(ValidationError): p.Define.model_validate(raw)


def test_prior_quotes_must_belong_to_named_reference_and_drafts_include_parents():
    raw = prior_request(context())
    wrong = mapping(raw)
    wrong["evidence"] = raw["sources"][0]
    model = p.Define.model_validate(raw)
    with pytest.raises(ValueError, match="named reference"):
        p.matrix_result(model, p.Matrix(corpus_id=uuid4(), corpus_sha256="0"*64, mappings=[wrong]))
    with pytest.raises(ValueError, match="parents"):
        p.draft_result(model, p.Draft(corpus_id=uuid4(), corpus_sha256="0"*64, claim_ids=["dependent"], review_only_confirmed=True))
    draft = p.draft_result(model, p.Draft(corpus_id=uuid4(), corpus_sha256="0"*64, claim_ids=["dependent", "base"], review_only_confirmed=True))
    assert draft["claims"][0]["claim_id"] == "base"
    assert "of claim 1" in draft["claims"][1]["text"]
    assert not draft["external_timestamp_or_publication_proof"]


@pytest.mark.asyncio
async def test_prior_workflow_replays_and_withdrawal_blocks_descendant():
    ctx, raw = context(), None
    raw = prior_request(ctx)
    corpus = await p.perform(ctx, "prior_art.define", raw)
    result = await p.perform(ctx, "prior_art.matrix", {"corpus_id": corpus["record_id"], "corpus_sha256": corpus["payload_sha256"], "mappings": [mapping(raw)]})
    checked = await p.analysis_context(ctx, result["record_id"])
    assert checked["deterministic_replay_verified"]
    ctx.store.withdrawn.add(UUID(raw["sources"][1]["source_id"]))
    with pytest.raises(RecordUnavailable): await p.analysis_context(ctx, result["record_id"])


def test_chaos_duplicate_message_exposes_at_most_once_failure_and_dedup_guard_repairs_model():
    model = c.Define.model_validate(chaos_request())
    request = run_request()
    result = c.run_result(model, request)
    run = result["runs"][0]
    assert run["baseline"]["final_state"]["ledger"]["applied"] == 1
    assert run["faulted"]["final_state"]["ledger"]["applied"] == 2
    assert run["faults_exposed_invariant_failure"]
    assert run["faulted"]["trace_sha256"] == sha(run["faulted"]["trace"])
    repaired = c.run_result(c.Define.model_validate(chaos_request(deduplicate=True)), request)
    assert repaired["all_tested_runs_satisfied_conditions"]
    assert repaired["runs"][0]["faulted"]["trace"][-1]["outcome"] == "guard_rejected"


@pytest.mark.parametrize("seed", [0, 1, 17, 101, 2**32-1])
def test_chaos_seed_replay_is_byte_deterministic(seed):
    model = c.Define.model_validate(chaos_request())
    request = run_request(seeds=[seed], faults=[fault(probability_basis_points=3700)])
    assert json.dumps(c.run_result(model, request), sort_keys=True) == json.dumps(c.run_result(model, request), sort_keys=True)


def test_chaos_drop_breaks_liveness_and_crash_resets_only_volatile_state():
    request = run_request(faults=[fault("drop")])
    dropped = c.run_result(c.Define.model_validate(chaos_request()), request)["runs"][0]
    assert dropped["faults_exposed_terminal_failure"] and not dropped["faults_exposed_invariant_failure"]
    crashed = run_request(faults=[fault("crash", start_tick=2, end_tick=2), fault("recover", start_tick=3, end_tick=3)])
    durable = c.run_result(c.Define.model_validate(chaos_request()), crashed)["runs"][0]["faulted"]
    volatile = c.run_result(c.Define.model_validate(chaos_request(volatile=True)), crashed)["runs"][0]["faulted"]
    assert durable["final_state"]["ledger"]["applied"] == 1
    assert volatile["final_state"]["ledger"]["applied"] == 0
    assert durable["alive"]["ledger"] and volatile["alive"]["ledger"]


def test_chaos_events_at_exact_horizon_are_processed_and_budget_is_not_success():
    raw = chaos_request()
    raw["initial_messages"][0]["at_tick"] = 10
    result = c.run_result(c.Define.model_validate(raw), run_request(faults=[]))["runs"][0]["faulted"]
    assert result["processed_events"] == 1 and result["terminal_conditions_met"]
    raw["initial_messages"][0]["at_tick"] = 11
    result = c.run_result(c.Define.model_validate(raw), run_request(faults=[]))["runs"][0]["faulted"]
    assert result["status"] == "horizon_reached" and result["processed_events"] == 0
    limited = c.run_result(c.Define.model_validate(chaos_request()), run_request(maximum_events=1))
    assert limited["runs"][0]["faulted"]["status"] == "event_budget_exhausted"
    assert not limited["all_tested_runs_satisfied_conditions"]


def test_chaos_integer_dsl_rejects_code_float_division_and_undeclared_updates():
    for text in ["__import__('os').system('id')", "value / 2", "0.5", "value**2", "unknown+1"]:
        raw = chaos_request()
        raw["machines"][0]["handlers"][0]["assign"]["applied"] = text
        with pytest.raises(ValidationError): c.Define.model_validate(raw)
    raw = chaos_request()
    raw["machines"][0]["handlers"][0]["assign"] = {"foreign": "1"}
    with pytest.raises(ValidationError): c.Define.model_validate(raw)


def test_chaos_atomic_writes_use_pretransition_values():
    raw = chaos_request()
    machine = raw["machines"][0]
    machine["variables"].append({"name": "copy", "minimum": 0, "maximum": 10, "initial": 0})
    machine["handlers"][0]["assign"]["copy"] = "applied"
    result = c.run_result(c.Define.model_validate(raw), run_request(faults=[]))["runs"][0]["faulted"]
    assert result["final_state"]["ledger"] == {"applied": 1, "copy": 0}


def test_chaos_two_machine_messages_read_pretransition_state_and_reach_declared_target():
    raw = chaos_request()
    raw["machines"][0]["handlers"][0]["emit"] = [{"target": "replica", "event": "commit", "value": "applied+value", "delay_ticks": 2}]
    raw["machines"].append({"id": "replica", "variables": [{"name": "seen", "minimum": 0, "maximum": 10, "initial": 0}],
                            "handlers": [{"event": "commit", "assign": {"seen": "value"}}]})
    result = c.simulation(c.Define.model_validate(raw), run_request(faults=[]), 17)
    assert result["final_state"]["replica"]["seen"] == 1
    assert result["trace"][-1]["tick"] == 3
    assert result["handler_coverage"] == [["ledger", "charge"], ["replica", "commit"]]


def test_chaos_unknown_fault_target_and_probability_out_of_range_fail_closed():
    with pytest.raises(ValueError, match="unknown"):
        c.simulation(c.Define.model_validate(chaos_request()), run_request(faults=[fault(target="foreign")]), 17)
    for value in [-1, 10001, True, 1.5]:
        with pytest.raises(ValidationError): run_request(faults=[fault(probability_basis_points=value)])


def test_chaos_declared_state_bound_failure_emits_attempted_update_without_corrupting_state():
    raw = chaos_request()
    raw["machines"][0]["variables"][0]["maximum"] = 1
    result = c.simulation(c.Define.model_validate(raw), run_request(), 17)
    assert result["status"] == "invariant_violation"
    assert result["invariant_failures"] == [{"id": "variable_bounds", "variables": ["applied"]}]
    assert result["final_state"]["ledger"]["applied"] == 1
    assert result["trace"][-1]["attempted_updates"] == {"applied": 2}


def test_chaos_seeded_duplicate_draw_matches_independent_hash_oracle():
    model = c.Define.model_validate(chaos_request())
    request = run_request(faults=[fault(probability_basis_points=5000)])
    for seed in range(20):
        expected_duplicate = int.from_bytes(hashlib.sha256(f"skylee-chaos-v1\x00{seed}:fault:1:duplicate".encode()).digest()[:8], "big") % 10000 < 5000
        result = c.simulation(model, request, seed)
        assert bool(result["invariant_failures"]) is expected_duplicate


@pytest.mark.asyncio
async def test_chaos_workflow_checked_result_rejects_modified_trace():
    ctx = context()
    defined = await c.perform(ctx, "chaos.define", chaos_request(ctx))
    request = {**run_request().model_dump(mode="json"), **selected(defined["record_id"], defined["payload_sha256"])}
    result = await c.perform(ctx, "chaos.run", request)
    assert (await c.analysis_context(ctx, result["record_id"]))["deterministic_replay_verified"]
    ctx.store.records[UUID(result["record_id"])]["payload"]["result"]["runs"][0]["faulted"]["trace"][0]["value"] += 1
    with pytest.raises(ValueError, match="deterministic replay"): await c.analysis_context(ctx, result["record_id"])


def test_hardware_bom_exact_cost_alternative_supplier_and_critical_path():
    parsed = h.parse_bytes(BOM, hardware_request())
    result = h.analyze(parsed, analysis_request(use_undated_csv_supply_assertions=True))
    assert result["known_selected_route_cost"] == "25/2"
    assert result["critical_known_path"] == ["chip", "board"]
    assert result["critical_known_path_days"] == 18
    alternate = h.analyze(parsed, analysis_request(use_undated_csv_supply_assertions=True, blocked_countries=["US"]))
    assert alternate["critical_known_path_days"] == 25 and alternate["known_selected_route_cost"] == "12"
    assert alternate["selected_supply_routes"][1]["single_declared_supplier"]


def test_hardware_undated_supply_requires_optin_and_unknown_is_not_zero():
    parsed = h.parse_bytes(BOM, hardware_request())
    result = h.analyze(parsed, analysis_request())
    assert len(result["unavailable_components"]) == 2
    assert not result["cost_is_complete"] and not result["schedule_complete"]
    assert all(v is None for v in result["assembly_completion_days"].values())


def test_hardware_expired_fact_does_not_fall_back_to_undated_csv_fact():
    ctx = context()
    fact = {"component": "chip", "supplier": "one", "country": "US", "lead_days": 1, "unit_cost": "1",
            "valid_from": "2020-01-01", "valid_until": "2024-12-31", "evidence": quote(ctx), "owner_reviewed": True}
    result = h.analyze(h.parse_bytes(BOM, hardware_request()), analysis_request(use_undated_csv_supply_assertions=True, supplies=[fact]))
    assert next(r for r in result["selected_supply_routes"] if r["component"] == "chip")["supplier"] == "two"


def test_hardware_dependency_cycles_are_unresolved_not_a_short_critical_path():
    cyclic = BOM.replace(b"14,1.25,\n", b"14,1.25,board\n").replace(b"21,1.00,\n", b"21,1.00,board\n")
    result = h.analyze(h.parse_bytes(cyclic, hardware_request()), analysis_request(use_undated_csv_supply_assertions=True))
    assert result["unresolved_dependency_cycle_nodes"] == ["board", "chip"]
    assert result["critical_known_path_days"] is None and not result["schedule_complete"]


def test_hardware_large_extended_cost_keeps_exact_rational_sum():
    huge = BOM.replace(b"chip,2,", b"chip,1000000,").replace(b",1.25,", b",1000000000,").replace(b",1.00,", b",1000000000,")
    result = h.analyze(h.parse_bytes(huge, hardware_request()), analysis_request(use_undated_csv_supply_assertions=True))
    assert result["known_selected_route_cost"] == "1000000000000010"


@pytest.mark.parametrize("bad", [
    BOM.replace(b"lead_days", b"lead_seconds"), BOM.replace(b",14,", b",-1,"), BOM.replace(b",14,", b",1e3,"),
    BOM.replace(b"chip,2,two", b"chip,3,two"), BOM.replace(b"chip,2,two", b"chip,2,one"),
    BOM.replace(b"board,1", b"=cmd,1"), BOM.replace(b"10,chip", b"10,missing"),
    BOM.replace(b",1.25,", b",NaN,"), BOM.replace(b",US,", b",USA,"),
])
def test_hardware_csv_rejects_malformed_and_ambiguous_input(bad):
    with pytest.raises(ValueError): h.parse_bytes(bad, hardware_request())


KICAD = b'''<export version="D"><components><comp ref="U1"><value>MCU</value><footprint>QFN</footprint></comp><comp ref="C1"><value>100n</value></comp></components><nets><net code="1" name="VCC"><node ref="U1" pin="1"/><node ref="C1" pin="1"/></net></nets></export>'''


def test_kicad_parser_models_net_hyperedges_without_inventing_causality():
    parsed = h.parse_bytes(KICAD, hardware_request(format="kicad_xml"))
    result = h.analyze(parsed, analysis_request())
    assert result["electrical_connected_components"] == [["C1", "U1"]]
    assert result["electrical_net_incidence"] == {"C1": 1, "U1": 1}
    assert all(not row["depends_on"] for row in parsed["components"])


@pytest.mark.parametrize("data", [
    b'<!DOCTYPE export [<!ENTITY x SYSTEM "file:///etc/passwd">]><export>&x;</export>',
    KICAD.replace(b'ref="C1" pin="1"', b'ref="U1" pin="1"'),
    KICAD.replace(b'ref="C1" pin="1"', b'ref="C2" pin="1"'),
    KICAD.decode().encode("utf-16"),
    b"<export>"+b"<x>"*20+b"</x>"*20+b"</export>",
])
def test_kicad_parser_rejects_entities_encoding_ambiguity_duplicates_and_depth(data):
    with pytest.raises(ValueError): h.parse_bytes(data, hardware_request(format="kicad_xml"))


def binary_stl(triangles):
    return b"synthetic".ljust(80, b"\0")+struct.pack("<I", len(triangles))+b"".join(struct.pack("<12fH", 0, 0, 0, *(n for vertex in triangle for n in vertex), 0) for triangle in triangles)


def test_stl_closed_tetrahedron_analytic_volume_area_and_units():
    a, b, cc, d = (0, 0, 0), (1, 0, 0), (0, 1, 0), (0, 0, 1)
    data = binary_stl([(a, cc, b), (a, b, d), (a, d, cc), (b, cc, d)])
    result = h.parse_bytes(data, hardware_request(format="stl"))
    assert result["closed_oriented_edge_incidence_check"]
    assert result["oriented_closed_mesh_volume_mm3"] == pytest.approx(1/6)
    assert result["surface_area_mm2"] == pytest.approx(1.5+3**.5/2)
    scaled = h.parse_bytes(data, hardware_request(format="stl", length_unit="m"))
    assert scaled["oriented_closed_mesh_volume_mm3"] == pytest.approx(1e9/6)
    assert not scaled["self_intersections_checked"]


def test_stl_open_surface_has_no_closed_volume_and_ascii_matches_binary():
    vertices = [(0, 0, 0), (1, 0, 0), (0, 1, 0)]
    ascii_stl = b"solid test\nfacet normal 0 0 1\nouter loop\nvertex 0 0 0\nvertex 1 0 0\nvertex 0 1 0\nendloop\nendfacet\nendsolid test"
    left = h.parse_bytes(ascii_stl, hardware_request(format="stl"))
    right = h.parse_bytes(binary_stl([vertices]), hardware_request(format="stl"))
    assert left["surface_area_mm2"] == right["surface_area_mm2"] == .5
    assert left["oriented_closed_mesh_volume_mm3"] is None and left["boundary_edges"] == 3
    for malformed in [ascii_stl+b"garbage", ascii_stl.replace(b"outer loop", b"invoke evil"), binary_stl([vertices])[:-1], binary_stl([[(float("nan"),0,0), *vertices[1:]]])]:
        with pytest.raises(ValueError): h.parse_bytes(malformed, hardware_request(format="stl"))


def test_hardware_ingestion_does_not_invent_stl_length_units():
    data = binary_stl([[(0,0,0), (1,0,0), (0,1,0)]])
    pages = h.ingestion_pages(data, "model/stl")
    report = json.loads(pages[0][1])
    assert report["physical_unit_unknown"] and report["length_unit_declared_by_owner"] is None
    assert report["surface_area_native_units_squared"] == .5
    assert not any(key.endswith("_mm") or key.endswith("_mm2") or key.endswith("_mm3") for key in report)


def test_hardware_ingestion_rejects_unsupported_xml_and_preserves_kicad_structure():
    report = json.loads(h.ingestion_pages(KICAD, "application/vnd.skylee.kicad+xml")[0][1])
    assert [row["id"] for row in report["components"]] == ["C1", "U1"]
    with pytest.raises(ValueError): h.ingestion_pages(KICAD, "application/xml")


@pytest.mark.asyncio
async def test_hardware_end_to_end_file_replay_and_withdrawal():
    ctx = context()
    file_id, digest = file_fixture(ctx, BOM)
    parsed = await h.perform(ctx, "hardware.parse", {"file_id": str(file_id), "file_sha256": digest, "format": "bom_csv"})
    request = analysis_request(parsing_id=parsed["record_id"], parsing_sha256=parsed["payload_sha256"], use_undated_csv_supply_assertions=True)
    analyzed = await h.perform(ctx, "hardware.analyze", request.model_dump(mode="json"))
    assert (await h.analysis_context(ctx, analyzed["record_id"]))["deterministic_replay_verified"]
    ctx.store.withdrawn.add(file_id)
    with pytest.raises(RecordUnavailable): await h.analysis_context(ctx, analyzed["record_id"])


@pytest.mark.parametrize("seed", range(8))
def test_structuring_pareto_matches_independent_full_enumeration(seed):
    rng = random.Random(seed)
    raw = structuring_request()
    for o in raw["options"]:
        o["annual_cost"], o["risk_units"], o["substance_units"] = str(rng.randrange(1, 15)), rng.randrange(8), rng.randrange(1, 6)
    model = s.Define.model_validate(raw)
    request = s.Optimize(**selected(), as_of=date(2025, 1, 1))
    result = s.optimize(model, request)
    possibilities = []
    for left, right in product(model.options, repeat=2):
        metric = (Fraction(left.annual_cost)+Fraction(right.annual_cost), left.risk_units+right.risk_units, left.substance_units+right.substance_units)
        possibilities.append((left.id, right.id, metric))
    expected = {(a, b) for a, b, score in possibilities if not any(all(x <= y for x, y in zip(other, score)) and other != score for _, _, other in possibilities)}
    actual = {(row["assignment"]["hold"], row["assignment"]["op"]) for row in result["pareto_frontier"]}
    assert expected == actual and result["assignments_enumerated"] == 9


def test_structuring_missing_dated_flow_rule_means_unknown_not_zero_tax():
    raw = structuring_request()
    raw["flows"] = [{"id": "license", "source_role": "op", "target_role": "hold", "commodity": "license", "annual_amount": "100", "source_indices": [0]}]
    model, request = s.Define.model_validate(raw), s.Optimize(**selected(), as_of=date(2025,1,1))
    absent = s.optimize(model, request)
    assert absent["feasible_assignments"] == 0 and absent["rejections_by_first_reason"]["dated_flow_rule_missing"] == 9
    raw["flow_rules"] = [{"commodity": "license", "source_option": "b", "target_option": "a", "cost_rate": "1/10", "fixed_cost": "1/2",
                         "risk_units": 0, "effective_from": "2024-01-01", "effective_until": "2026-12-31", "source_indices": [0]}]
    result = s.optimize(s.Define.model_validate(raw), request)
    assert result["feasible_assignments"] == 1
    assert result["pareto_frontier"][0]["annual_cost"] == "45/2"


def test_structuring_date_capability_exclusion_and_budget_constraints():
    raw = structuring_request()
    raw["options"][0]["effective_until"] = "2024-12-31"
    raw["options"][2]["capabilities"] = []
    raw["exclusions"] = [{"id": "specific", "simultaneous_assignment": {"hold": "b", "op": "b"},
                           "explanation": "Explicit synthetic incompatibility assumption.", "source_indices": [0]}]
    result = s.optimize(s.Define.model_validate(raw), s.Optimize(**selected(), as_of=date(2025,1,1)))
    assert result["feasible_assignments"] == 0
    assert result["rejections_by_first_reason"]["excluded_combination"] == 1
    assert sum(result["rejections_by_first_reason"].values()) == 9
    capped = s.optimize(s.Define.model_validate(structuring_request()), s.Optimize(**selected(), as_of=date(2025,1,1), maximum_annual_cost="1"))
    assert capped["feasible_assignments"] == 0 and capped["rejections_by_first_reason"]["budget_cap"] == 9


def test_structuring_excessive_space_and_unreviewed_rules_rejected():
    raw = structuring_request()
    raw["roles"] = [{"id": f"role{i}", "description": "Declared finite role", "options": ["a", "b", "c"]} for i in range(8)]
    for index in range(3, 8): raw["options"].append(option(f"v{index}", index, index))
    for role in raw["roles"]: role["options"] = [o["id"] for o in raw["options"]]
    with pytest.raises(ValidationError, match="65,536"): s.Define.model_validate(raw)
    raw = structuring_request()
    raw["options"][0]["source_indices"] = [20]
    with pytest.raises(ValidationError, match="indices"): s.Define.model_validate(raw)


@pytest.mark.asyncio
async def test_structuring_workflow_replay_and_consent_revocation():
    ctx = context()
    defined = await s.perform(ctx, "structuring.define", structuring_request(ctx))
    result = await s.perform(ctx, "structuring.optimize", {**selected(defined["record_id"], defined["payload_sha256"]), "as_of": "2025-01-01"})
    assert (await s.analysis_context(ctx, result["record_id"]))["deterministic_replay_verified"]
    ctx.denied.add("simulation")
    with pytest.raises(Exception, match="simulation"): await s.analysis_context(ctx, result["record_id"])


@pytest.mark.parametrize("module,operation,builder,scope", [
    (q, "probe.prepare", probe_request, "simulation"), (p, "prior_art.define", prior_request, "memory"),
    (c, "chaos.define", chaos_request, "simulation"), (s, "structuring.define", structuring_request, "simulation"),
])
@pytest.mark.asyncio
async def test_engineering_admission_blocks_denied_consent_before_source_decryption(module, operation, builder, scope):
    ctx = context()
    request = builder(ctx)
    ctx.denied.add(scope)
    with pytest.raises(Exception, match=scope): await module.perform(ctx, operation, request)
    assert not ctx.store.gets and not ctx.store.writes


@pytest.mark.parametrize("module,operation,builder", [
    (q, "probe.prepare", probe_request), (p, "prior_art.define", prior_request),
    (c, "chaos.define", chaos_request), (s, "structuring.define", structuring_request),
])
@pytest.mark.asyncio
async def test_engineering_definition_rejects_foreign_owner_and_hash_substitution(module, operation, builder):
    ctx = context()
    request = builder(ctx)
    source = UUID(request["sources"][0]["source_id"])
    ctx.store.records[source]["owner"] = uuid4()
    with pytest.raises(RecordUnavailable): await module.perform(ctx, operation, request)
    ctx.store.records[source]["owner"] = ctx.owner
    mutated = deepcopy(request)
    mutated["sources"][0]["payload_sha256"] = "f"*64
    with pytest.raises(ValueError, match="digest"): await module.perform(ctx, operation, mutated)
    assert not ctx.store.writes


@pytest.mark.asyncio
async def test_hardware_missing_consent_blocks_raw_file_read_and_foreign_owner_is_hidden():
    ctx = context()
    source, digest = file_fixture(ctx, BOM)
    request = {"file_id": str(source), "file_sha256": digest, "format": "bom_csv"}
    ctx.denied.add("memory")
    with pytest.raises(Exception, match="memory"): await h.perform(ctx, "hardware.parse", request)
    assert not ctx.store.descriptions and not ctx.store.writes
    ctx.denied.clear()
    ctx.store.records[source]["owner"] = uuid4()
    with pytest.raises(RecordUnavailable): await h.perform(ctx, "hardware.parse", request)
