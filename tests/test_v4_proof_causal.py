"""Real exact-arithmetic/SCM checks; model, identity and storage I/O are test doubles."""
from __future__ import annotations

from copy import deepcopy
from fractions import Fraction
import importlib.util
import json
from pathlib import Path
import random
import subprocess
import sys
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from skylee.crypto import canonical, digest
from skylee.sovereign import causal, proof_loop as proof
from skylee.sovereign.formal import (CapacityExceeded, Constraint, LinearProblem, compile_rows,
                                    rational, render, verify_witness)
from skylee.sovereign.store import RecordUnavailable


def const(value):
    return {"op": "const", "value": str(value)}


def var(name):
    return {"op": "var", "name": name}


def add(*args):
    return {"op": "add", "args": list(args)}


def mul(value, name):
    return {"op": "mul", "args": [const(value), var(name)]}


def constraint(identifier, left, relation, right):
    return Constraint.model_validate({"id": identifier, "left": left, "relation": relation, "right": right})


def linear(constraints, variables=("x",)):
    return LinearProblem(variables=list(variables), constraints=constraints)


def formalization(problem, claim):
    return proof.Formalization(problem=problem, claim=claim, claim_statement="The stated limit follows from these explicit assumptions.",
        claim_binding_ids=["source"],
        variables=[proof.VariableMeaning(name=name, meaning=f"The explicit {name} quantity", unit="units", binding_ids=["source"])
                   for name in problem.variables],
        premises=[proof.PremiseMeaning(constraint_id=row.id, binding_ids=["source"], interpretation="Owner must verify this source interpretation.")
                  for row in problem.constraints],
        interpretation_limits=["The natural-language correspondence remains an owner assertion."])


def simple_formalization():
    premises = linear([constraint("lower", var("x"), "ge", const(2)), constraint("upper", var("x"), "le", const(5))])
    return formalization(premises, constraint("claim", var("x"), "ge", const(1)))


def independent_checker():
    path = Path(__file__).resolve().parents[1] / "scripts" / "verify_proof_bundle.py"
    spec = importlib.util.spec_from_file_location("independent_proof_checker", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StoreFixture:
    """Test-only owner/ancestry fixture; production code uses encrypted Store."""
    def __init__(self, ctx):
        self.ctx, self.records, self.withdrawn = ctx, {}, set()
        self.gets, self.descriptions, self.writes = [], [], []

    def add(self, kind, payload, *, parents=(), owner=None, metadata=None):
        rid = uuid4()
        self.records[rid] = {"id": str(rid), "kind": kind, "payload": deepcopy(payload),
            "parents": [str(x) for x in parents], "metadata": metadata or {},
            "created_at": "2026-12-01T12:00:00+00:00", "owner": owner or self.ctx.owner}
        return rid

    def live(self, rid, visited=None):
        rid, visited = UUID(str(rid)), set() if visited is None else visited
        if rid in visited:
            return
        visited.add(rid)
        if rid not in self.records or rid in self.withdrawn or self.records[rid]["owner"] != self.ctx.owner:
            raise RecordUnavailable("Record unavailable")
        for parent in self.records[rid]["parents"]:
            self.live(parent, visited)

    async def describe(self, rid, kind=None):
        rid = UUID(str(rid)); self.descriptions.append(rid); self.live(rid)
        row = self.records[rid]
        if kind and kind != row["kind"]:
            raise RecordUnavailable("Record unavailable")
        self.ctx.read_sources.add(rid)
        return {"id": str(rid), "kind": row["kind"], "metadata": {
            "encrypted_bytes": len(canonical(row["payload"])) + 100, **row["metadata"]}, "parents": row["parents"]}

    async def get(self, rid, kind=None):
        rid = UUID(str(rid)); self.gets.append(rid); self.live(rid)
        row = self.records[rid]
        if kind and row["kind"] != kind:
            raise RecordUnavailable("Record unavailable")
        self.ctx.read_sources.add(rid)
        return deepcopy({key: value for key, value in row.items() if key != "owner"})

    async def create(self, kind, payload, parents=None, metadata=None):
        for parent in parents or []:
            self.live(parent)
        rid = self.add(kind, payload, parents=parents or [], metadata=metadata)
        self.writes.append(rid)
        self.ctx.read_sources.add(rid)
        return rid


class LocalModelFixture:
    def __init__(self, replies, callback=None):
        self.replies, self.calls, self.callback = list(replies), [], callback

    async def complete(self, messages, tier, external, max_tokens, run):
        assert external is False and tier == 2 and max_tokens <= 4096
        self.calls.append(deepcopy(messages))
        run.provider, run.model, run.finish_reason = "test-local-fixture", "test-json-fixture", "stop"
        if self.callback:
            self.callback()
        return self.replies.pop(0)


class ContextFixture:
    def __init__(self, replies=()):
        self.tenant, self.owner = uuid4(), uuid4()
        self.read_sources, self.consents = set(), []
        self.allowed = {"memory", "simulation"}
        self.store, self.router = StoreFixture(self), LocalModelFixture(replies)

    async def require_consent(self, scope):
        if scope not in self.allowed:
            raise PermissionError("Consent denied")
        self.consents.append(scope)
        return 1


def source(ctx, text="The explicit quantity x must be at least 2 and at most 5 units."):
    rid = ctx.store.add("memory.assertion", {"text": text})
    return proof.SourceQuote(binding_id="source", source_id=rid, pointer="/text", start=0, quote=text)


async def proposed(ctx, value=None):
    value = value or simple_formalization()
    quote = source(ctx)
    ctx.router.replies = [json.dumps(value.model_dump(mode="json"))]
    result = await proof.perform(ctx, "proof.propose", {"question": "Does the lower bound follow?", "sources": [quote.model_dump(mode="json")]})
    return result, quote


async def checked_proposal(ctx, proposal):
    return await proof.perform(ctx, "proof.check", {"proposal_id": proposal["record_id"],
        "proposal_sha256": proposal["proposal_sha256"], "owner_approved": True,
        "review_note": "I checked the source meaning, units, assumptions and exact encoding."})


def test_exact_linear_entailment_has_positive_combination_and_consistency_witness():
    p = linear([constraint("a", var("x"), "ge", const(2)), constraint("b", var("y"), "ge", const(3))], ("x", "y"))
    claim = constraint("sum", add(var("x"), var("y")), "ge", const(5))
    result = proof.check_claim(p, claim)
    assert result["status"] == "entailed" and result["entailed"] is True
    assert verify_witness(p, result["premises"]["witness"])
    assert result["directions"][0]["weights"] == {"a:ge": "1", "b:ge": "1"}
    assert proof.verify_checked_result(formalization(p, claim), result)


def test_claim_on_closed_boundary_does_not_require_a_chosen_epsilon():
    bound = "1/100000000000000000000000000000000000000000000000000"
    p = linear([constraint("upper", var("x"), "le", const(bound))])
    target = constraint("same", var("x"), "le", const(bound))
    assert proof.check_claim(p, target)["status"] == "entailed"
    tighter = constraint("tighter", var("x"), "le", const("0"))
    answer = proof.check_claim(p, tighter)
    assert answer["status"] == "not_entailed" and rational(answer["counterexample"]["x"]) > 0
    assert proof.verify_checked_result(formalization(p, tighter), answer)


def test_equality_requires_both_directions_and_constant_tautology_accepts_empty_weights():
    p = linear([constraint("lower", var("x"), "ge", const(2)), constraint("upper", var("x"), "le", const(2))])
    claim = constraint("equal", var("x"), "eq", const(2))
    answer = proof.check_claim(p, claim)
    assert len(answer["directions"]) == 2
    assert proof.verify_checked_result(formalization(p, claim), answer)
    answer["directions"].pop()
    assert not proof.verify_checked_result(formalization(p, claim), answer)
    constant_claim = constraint("true", const(1), "le", const(2))
    constant_answer = proof.check_claim(p, constant_claim)
    assert constant_answer["directions"][0]["weights"] == {}
    assert proof.verify_checked_result(formalization(p, constant_claim), constant_answer)


def test_inconsistent_premises_are_never_reported_as_vacuously_entailed():
    p = linear([constraint("lower", var("x"), "ge", const(2)), constraint("upper", var("x"), "le", const(1))])
    claim = constraint("any_claim", var("x"), "eq", const(999))
    answer = proof.check_claim(p, claim)
    assert answer["status"] == "inconsistent_premises" and answer["entailed"] is False
    assert proof.verify_checked_result(formalization(p, claim), answer)
    answer["entailed"] = True
    assert not proof.verify_checked_result(formalization(p, claim), answer)


def test_counterexample_can_be_unbounded_and_is_exactly_checked():
    p = linear([constraint("positive", var("x"), "ge", const(0))])
    claim = constraint("unsupported", var("x"), "le", const(10))
    answer = proof.check_claim(p, claim)
    assert answer["status"] == "not_entailed" and rational(answer["counterexample"]["x"]) > 10
    assert proof.verify_checked_result(formalization(p, claim), answer)
    answer["counterexample"]["x"] = "10"
    assert not proof.verify_checked_result(formalization(p, claim), answer)


def test_proof_capacity_exhaustion_does_not_create_a_certificate():
    rows = [proof.StrictRow({"x": Fraction(1)}, Fraction(1), {"upper": Fraction(1)}),
            proof.StrictRow({"x": Fraction(-1)}, Fraction(0), {"lower": Fraction(1)})]
    with pytest.raises(CapacityExceeded):
        proof._strict_feasibility(["x"], rows, max_operations=0)


def test_large_cancelling_witness_cannot_exceed_portable_checker_budget():
    big = {"op": "mul", "args": [const(str(10**80)) for _ in range(5)]}
    left = {"op": "mul", "args": [big, var("x")]}
    right = {"op": "mul", "args": [big, var("y")]}
    p = linear([constraint("comparison", left, "ge", right), constraint("size", var("y"), "eq", big)], ("x", "y"))
    with pytest.raises(CapacityExceeded, match="portable checker"):
        proof.check_claim(p, constraint("tautology", const(1), "le", const(2)))


def test_two_dimensional_entailment_matches_independent_vertex_enumeration():
    rng = random.Random(19283)
    for index in range(40):
        inequalities = [(1, 0, 3), (-1, 0, 3), (0, 1, 3), (0, -1, 3)]
        inequalities.extend((rng.choice([-3, -2, -1, 1, 2, 3]), rng.choice([-3, -1, 1, 3]), rng.randint(1, 5)) for _ in range(3))
        p = linear([constraint(f"r{i}", add(mul(a, "x"), mul(b, "y")), "le", const(c))
                    for i, (a, b, c) in enumerate(inequalities)], ("x", "y"))
        vertices = []
        for i, (a, b, c) in enumerate(inequalities):
            for d, e, f in inequalities[i + 1:]:
                determinant = a * e - b * d
                if not determinant:
                    continue
                x, y = Fraction(c * e - b * f, determinant), Fraction(a * f - c * d, determinant)
                if all(g * x + h * y <= j for g, h, j in inequalities):
                    vertices.append((x, y))
        u, v = rng.randint(-4, 4), rng.randint(-4, 4)
        maximum = max(u * x + v * y for x, y in vertices)
        threshold = maximum if index % 2 else maximum - Fraction(1, 1000000)
        claim = constraint("claim", add(mul(u, "x"), mul(v, "y")), "le", const(render(threshold)))
        answer = proof.check_claim(p, claim)
        assert answer["entailed"] == (maximum <= threshold)
        assert proof.verify_checked_result(formalization(p, claim), answer)


def test_generated_rational_cases_match_actual_z3_negation_checks():
    z3 = pytest.importorskip("z3")
    rng = random.Random(8383)
    for index in range(64):
        p = linear([constraint("lower", var("x"), "ge", const(-5)), constraint("upper", var("x"), "le", const(5)),
            constraint("lower_y", var("y"), "ge", const(-5)), constraint("upper_y", var("y"), "le", const(5)),
            constraint("diagonal", add(mul(rng.randint(-4, 4), "x"), mul(rng.randint(-4, 4), "y")), "le", const(rng.randint(0, 6)))], ("x", "y"))
        claim = constraint("claim", add(mul(rng.randint(-4, 4), "x"), mul(rng.randint(-4, 4), "y")),
                           ["le", "ge", "eq"][index % 3], const(rng.randint(-12, 12)))
        symbols = {name: z3.Real(name) for name in p.variables}
        solver = z3.SolverFor("QF_LRA"); solver.set(timeout=2000)
        encode = lambda row: z3.Sum([z3.RealVal(render(value)) * symbols[name] for name, value in row.terms.items()]) <= z3.RealVal(render(row.rhs))
        solver.add(*[encode(row) for row in compile_rows(p)])
        targets = compile_rows(linear([claim], ("x", "y")))
        solver.add(z3.Not(z3.And(*[encode(row) for row in targets])))
        expected = str(solver.check())
        assert expected in {"sat", "unsat"}
        actual = proof.check_claim(p, claim)
        assert actual["entailed"] == (expected == "unsat")


@pytest.mark.asyncio
async def test_proposal_is_not_a_proof_and_approval_binds_exact_source_and_encoding():
    ctx = ContextFixture()
    proposal, quote = await proposed(ctx)
    assert proposal["status"] == "requires_explicit_owner_review" and len(ctx.router.calls) == 1
    result = await checked_proposal(ctx, proposal)
    bundle = result["bundle"]
    assert result["entailed"] is True and bundle["scope"]["natural_language_correspondence_proven"] is False
    snapshots = {str(quote.source_id): ctx.store.records[quote.source_id]["payload"]}
    assert proof.verify_bundle(bundle, snapshots)["valid"]
    independent = independent_checker().verify(bundle, snapshots)
    assert independent["valid"] and independent["entailed"] and independent["source_snapshots_checked"] == 1
    assert independent["owner_authentication_verified"] is False
    parents = ctx.store.records[UUID(result["record_id"])]["parents"]
    assert proposal["record_id"] in parents and str(quote.source_id) in parents


@pytest.mark.asyncio
async def test_non_entailment_and_inconsistency_exports_are_independently_checkable():
    checker = independent_checker()
    for premise, expected in [(constraint("upper", var("x"), "le", const(3)), "not_entailed"),
                              (constraint("upper", var("x"), "le", const(0)), "inconsistent_premises")]:
        p = linear([constraint("lower", var("x"), "ge", const(1)), premise])
        ctx = ContextFixture()
        proposal, _ = await proposed(ctx, formalization(p, constraint("claim", var("x"), "ge", const(2))))
        result = await checked_proposal(ctx, proposal)
        assert result["status"] == expected and not result["entailed"]
        assert checker.verify(result["bundle"])["valid"]


@pytest.mark.asyncio
async def test_tampered_certificate_is_rejected_even_after_rehashing_bundle():
    ctx = ContextFixture(); proposal, _ = await proposed(ctx)
    bundle = (await checked_proposal(ctx, proposal))["bundle"]
    modified = deepcopy(bundle)
    modified["result"]["directions"][0]["weights"] = {"lower:ge": "-1"}
    modified["bundle_sha256"] = digest(canonical({k: v for k, v in modified.items() if k != "bundle_sha256"}))
    assert not proof.verify_bundle(modified)["valid"]
    assert not independent_checker().verify(modified)["valid"]


@pytest.mark.asyncio
async def test_false_quote_or_offset_never_reaches_local_model():
    ctx = ContextFixture(); quote = source(ctx)
    for changes in ({"quote": "There is no upper bound in the source."}, {"start": 1}):
        value = quote.model_dump(mode="json") | changes
        with pytest.raises(ValueError, match="not exact"):
            await proof.perform(ctx, "proof.propose", {"question": "Check the number", "sources": [value]})
    assert not ctx.router.calls and not ctx.store.writes


@pytest.mark.asyncio
async def test_source_hash_change_or_withdrawal_blocks_proof_check():
    ctx = ContextFixture(); proposal, quote = await proposed(ctx)
    ctx.store.records[quote.source_id]["payload"]["other"] = "The source snapshot has changed."
    with pytest.raises(RecordUnavailable, match="changed"):
        await checked_proposal(ctx, proposal)
    ctx.store.withdrawn.add(quote.source_id)
    with pytest.raises(RecordUnavailable):
        await checked_proposal(ctx, proposal)
    assert len(ctx.store.writes) == 1


@pytest.mark.asyncio
async def test_source_withdrawal_during_model_call_prevents_proposal_publication():
    ctx = ContextFixture(); quote = source(ctx)
    ctx.router = LocalModelFixture([json.dumps(simple_formalization().model_dump(mode="json"))],
                                  lambda: ctx.store.withdrawn.add(quote.source_id))
    with pytest.raises(RecordUnavailable):
        await proof.perform(ctx, "proof.propose", {"question": "Check the number", "sources": [quote.model_dump(mode="json")]})
    assert len(ctx.router.calls) == 1 and not ctx.store.writes


@pytest.mark.asyncio
async def test_raw_file_parsed_size_is_admitted_before_payload_decryption():
    ctx = ContextFixture()
    rid = ctx.store.add("source.file", {"text": "A short fixture with oversized metadata"},
                        metadata={"parsed_encrypted_bytes": 2 * 1024 * 1024})
    quote = proof.SourceQuote(binding_id="source", source_id=rid, pointer="/text", start=0, quote="A short fixture")
    with pytest.raises(ValueError, match="pre-decryption"):
        await proof.bind_sources(ctx, [quote])
    assert ctx.store.gets == []


@pytest.mark.asyncio
async def test_cross_owner_source_or_missing_consent_cannot_reach_inference():
    ctx = ContextFixture(); quote = source(ctx)
    ctx.store.records[quote.source_id]["owner"] = uuid4()
    with pytest.raises(RecordUnavailable):
        await proof.perform(ctx, "proof.propose", {"question": "Check the number", "sources": [quote.model_dump(mode="json")]})
    ctx.allowed.clear()
    with pytest.raises(PermissionError):
        await proof.perform(ctx, "proof.propose", {"question": "Check the number", "sources": [quote.model_dump(mode="json")]})
    assert not ctx.router.calls


@pytest.mark.asyncio
async def test_owner_review_rejects_wrong_hash_false_or_coerced_approval():
    ctx = ContextFixture(); proposal, _ = await proposed(ctx)
    base = {"proposal_id": proposal["record_id"], "proposal_sha256": proposal["proposal_sha256"],
            "owner_approved": True, "review_note": "I reviewed every source interpretation."}
    for value in (False, "true", 1):
        with pytest.raises(ValidationError):
            await proof.perform(ctx, "proof.check", base | {"owner_approved": value})
    with pytest.raises(ValueError, match="digest"):
        await proof.perform(ctx, "proof.check", base | {"proposal_sha256": "0" * 64})
    assert len(ctx.store.writes) == 1


@pytest.mark.asyncio
async def test_local_formalization_repairs_once_and_then_fails_closed():
    ctx = ContextFixture(); quote = source(ctx)
    ctx.router.replies = ["invalid JSON", json.dumps(simple_formalization().model_dump(mode="json"))]
    request = {"question": "Check the lower bound", "sources": [quote.model_dump(mode="json")]}
    result = await proof.perform(ctx, "proof.propose", request)
    assert result["proposal"]["generator"]["validation_failures"] == ["JSONDecodeError"] and len(ctx.router.calls) == 2
    ctx.router.calls.clear(); ctx.router.replies = ["bad", "still bad"]
    with pytest.raises(ValueError, match="two bounded"):
        await proof.perform(ctx, "proof.propose", request)
    assert len(ctx.router.calls) == 2 and len(ctx.store.writes) == 1


def test_proposals_reject_unknown_bindings_nonlinear_terms_and_invalid_pointer_escapes():
    value = simple_formalization().model_dump(mode="json")
    value["claim"]["left"] = {"op": "mul", "args": [var("x"), var("x")]}
    with pytest.raises(ValidationError):
        proof.Formalization.model_validate(value)
    with pytest.raises(ValueError):
        proof.pointer_tokens("/bad~2escape")
    with pytest.raises(ValueError):
        proof.source_field({"a/b": {"~value": ["right"]}}, "/a~1b/~0value/01")
    assert proof.source_field({"a/b": {"~value": ["right"]}}, "/a~1b/~0value/0") == "right"
    with pytest.raises(ValueError, match="Duplicate"):
        proof.parse_proposal('{"claim":1,"claim":2}')
    with pytest.raises(ValueError, match="Nonfinite"):
        proof.parse_proposal('{"constant":NaN}')
    with pytest.raises(ValueError, match="unknown"):
        proof.validate_references(simple_formalization(), [])


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["exchange.capsule", "threshold.shares"])
async def test_opaque_cryptographic_sources_are_denied_before_decryption(kind):
    ctx = ContextFixture()
    rid = ctx.store.add(kind, {"text": "A disguised cryptographic artifact."})
    quote = proof.SourceQuote(binding_id="source", source_id=rid, pointer="/text", start=0,
                              quote="A disguised cryptographic artifact.")
    with pytest.raises(ValueError, match="Opaque"):
        await proof.bind_sources(ctx, [quote])
    with pytest.raises(ValueError, match="Opaque"):
        await proof.bounded_record(ctx, rid)
    assert not ctx.store.gets and not ctx.router.calls


@pytest.mark.parametrize("pointer", ["/compiled", "/pii/mapping", "/account/access_token", "/metadata/privateKeyPem",
                                     "/keys/wrapped_secret", "/request/headers/Authorization"])
def test_secret_pointer_paths_are_rejected_before_source_read(pointer):
    with pytest.raises(ValidationError, match="Operational secrets"):
        proof.SourceQuote(binding_id="source", source_id=uuid4(), pointer=pointer, start=0, quote="private data")
    checker = independent_checker()
    assert checker.OMIT_KEYS == proof.OMIT_KEYS
    with pytest.raises(ValueError, match="Operational secrets"):
        checker.pointer_tokens(pointer)


@pytest.mark.asyncio
async def test_proof_analysis_context_reverifies_full_encoding_and_current_sources():
    ctx = ContextFixture(); proposal, quote = await proposed(ctx)
    result = await checked_proposal(ctx, proposal)
    context = await proof.analysis_context(ctx, result["record_id"])
    assert context["problem"] == proposal["proposal"]["formalization"]["problem"]
    assert context["claim"] == proposal["proposal"]["formalization"]["claim"]
    assert context["verification"]["valid"] and context["verification"]["source_snapshots_checked"] == 1
    ctx.store.withdrawn.add(quote.source_id)
    with pytest.raises(RecordUnavailable):
        await proof.analysis_context(ctx, result["record_id"])


@pytest.mark.asyncio
async def test_portable_export_verifier_runs_without_skylee_imports(tmp_path):
    ctx = ContextFixture(); proposal, quote = await proposed(ctx)
    result = await checked_proposal(ctx, proposal)
    path, sources = tmp_path / "bundle.json", tmp_path / "sources.json"
    path.write_text(json.dumps(result))
    sources.write_text(json.dumps({str(quote.source_id): ctx.store.records[quote.source_id]["payload"]}))
    script = Path(__file__).resolve().parents[1] / "scripts" / "verify_proof_bundle.py"
    completed = subprocess.run([sys.executable, "-I", str(script), str(path), "--sources", str(sources)],
                               text=True, capture_output=True, timeout=5, check=False)
    assert completed.returncode == 0, completed.stderr
    verified = json.loads(completed.stdout)
    assert verified["valid"] and verified["entailed"] and verified["source_snapshots_checked"] == 1
    result["bundle"]["result"]["premises"]["witness"]["x"] = "-50"
    result["bundle"]["bundle_sha256"] = digest(canonical({k: v for k, v in result["bundle"].items() if k != "bundle_sha256"}))
    path.write_text(json.dumps(result))
    completed = subprocess.run([sys.executable, "-I", str(script), str(path)], text=True, capture_output=True, timeout=5, check=False)
    assert completed.returncode == 1 and json.loads(completed.stdout)["valid"] is False


def basis(binding_ids=()):
    return {"status": "source_supported_assumption" if binding_ids else "owner_assumption", "binding_ids": list(binding_ids),
            "justification": "This is an explicit structural assumption requiring domain review."}


def parameter(value, binding_ids=()):
    return {"value": str(value), "basis": basis(binding_ids)}


def noise(kind="constant", **values):
    return {"kind": kind, "basis": basis(), **(values or {"constant": "0"})}


def node(name, *, parents=(), time=0, noise_value=None):
    return {"name": name, "meaning": f"Explicit variable {name}", "unit": "units", "time": time,
            "intercept": parameter(0), "parents": [{"parent": parent, "coefficient": parameter(value)} for parent, value in parents],
            "noise": noise_value or noise()}


def model(nodes):
    return causal.LinearSCM.model_validate({"title": "Synthetic test SCM", "time_axis": "Explicit relative stage labels",
        "nodes": nodes, "independent_exogenous_noises": True,
        "assumptions": ["The graph and parameters are stipulated; observational data did not identify them."]})


def chain():
    x = node("X", noise_value=noise("uniform", low="0", high="10"))
    y = node("Y", parents=[("X", -2)], time=1, noise_value=noise("uniform", low="-5", high="5"))
    z = node("Z", parents=[("Y", 3)], time=2, noise_value=noise("uniform", low="-20", high="20"))
    z["intercept"] = parameter(80)
    return model([x, y, z])


def intervene_request(intervention, outcomes, **values):
    return causal.InterventionRequest(model_id=uuid4(), model_sha256="0" * 64, intervention=intervention,
        outcomes=outcomes, seed=238, samples=2000, **values)


def counterfactual_request(observations, intervention):
    return causal.CounterfactualRequest(model_id=uuid4(), model_sha256="0" * 64, observations=observations,
        intervention=intervention, observation_description="Synthetic fully observed unit used to check exact mathematics.")


def test_exact_counterfactual_abduces_then_holds_unit_noises_fixed():
    result = causal.unit_counterfactual(chain(), counterfactual_request({"X": "0", "Y": "5", "Z": "110"}, {"X": "5"}))
    assert result["abduction"]["noise_values"] == {"X": "0", "Y": "5", "Z": "15"}
    assert result["prediction"]["counterfactual"] == {"X": "5", "Y": "-5", "Z": "80"}
    assert result["prediction"]["effects"] == {"X": "5", "Y": "-10", "Z": "-30"}
    assert result["scope"]["causal_identification_from_observations"] is False


def test_intervening_on_mediator_cuts_incoming_equation_and_noise():
    result = causal.unit_counterfactual(chain(), counterfactual_request({"X": "0", "Y": "5", "Z": "110"}, {"X": "5", "Y": "7"}))
    assert result["prediction"]["counterfactual"] == {"X": "5", "Y": "7", "Z": "116"}
    assert {("X", "Y")} == {(edge["parent"], edge["child"]) for edge in result["action"]["removed_incoming_edges"]}


def test_do_intervention_is_not_observational_conditioning_with_a_common_cause():
    m = model([node("U", noise_value=noise("discrete", values=["-1", "1"], probabilities=["1/2", "1/2"])),
               node("X", parents=[("U", 1)], time=1), node("Y", parents=[("U", 1), ("X", 1)], time=2)])
    result = causal.paired_intervention(m, intervene_request({"X": "1"}, ["U", "Y"]))
    # Conditioning on X=1 would select U=1 and hence Y=2. do(X=1) preserves U's population distribution.
    assert result["exact_model_expectations"]["Y"]["intervention"] == "1"
    assert result["exact_model_expectations"]["Y"]["effect"] == "1"
    assert result["summaries"]["U"]["paired_effect"]["mean"] == 0
    assert result["summaries"]["U"]["paired_effect"]["sample_standard_deviation"] == 0
    assert abs(result["summaries"]["Y"]["intervention"]["mean"] - 1) < .08


def test_common_random_numbers_cancel_downstream_noise_and_seed_is_reproducible():
    request = intervene_request({"X": "5"}, ["Y", "Z"], reference={"X": "1"})
    result = causal.paired_intervention(chain(), request)
    assert result == causal.paired_intervention(chain(), request)
    assert result["exact_model_expectations"]["Z"]["effect"] == "-24"
    assert result["summaries"]["Z"]["paired_effect"]["mean"] == pytest.approx(-24)
    assert result["summaries"]["Z"]["paired_effect"]["monte_carlo_standard_error"] < 1e-12


def test_partial_observations_and_impossible_noise_support_are_rejected():
    with pytest.raises(ValueError, match="every modeled node"):
        causal.unit_counterfactual(chain(), counterfactual_request({"X": "0", "Y": "5"}, {"X": "1"}))
    with pytest.raises(ValueError, match="outside the declared support"):
        causal.unit_counterfactual(chain(), counterfactual_request({"X": "0", "Y": "50", "Z": "230"}, {"X": "1"}))


def test_scm_graph_rejects_cycle_future_parent_duplicate_and_missing_nodes():
    invalid = [[node("A", parents=[("B", 1)]), node("B", parents=[("A", 1)])],
               [node("A", time=2), node("B", parents=[("A", 1)], time=1)],
               [node("A"), node("A")], [node("A", parents=[("Missing", 1)])]]
    for nodes in invalid:
        with pytest.raises(ValidationError):
            model(nodes)


@pytest.mark.parametrize("value", ["nan", "Infinity", "1/0", "1e309", str(10**13)])
def test_scm_rejects_nonfinite_or_unbounded_parameters(value):
    item = node("A"); item["intercept"] = parameter(value)
    with pytest.raises(ValidationError):
        model([item])


def test_noise_probabilities_use_exact_rationals_and_reject_ambiguous_shapes():
    causal.Noise.model_validate(noise("discrete", values=["0", "1", "2"], probabilities=["0.1", "0.2", "0.7"]))
    for specification in [noise("discrete", values=["0", "1", "2"], probabilities=["0.333", "0.333", "0.333"]),
                          noise("uniform", low="0", high="1", constant="0"),
                          noise("discrete", values=["0", "0"], probabilities=["1/2", "1/2"])]:
        with pytest.raises(ValidationError):
            causal.Noise.model_validate(specification)


def test_simulation_rejects_unknown_action_and_work_exceeding_bounds():
    with pytest.raises(ValueError, match="absent"):
        causal.paired_intervention(chain(), intervene_request({"Unknown": "1"}, ["Z"]))
    request = intervene_request({"X": "1"}, ["X", "Y", "Z"])
    request.samples = 10000
    large = model([node(f"N{i}", parents=[(f"N{j}", 1) for j in range(max(0, i - 4), i)], time=i) for i in range(24)])
    request.intervention = {"N0": "1"}; request.outcomes = ["N23"]
    with pytest.raises(CapacityExceeded, match="one million"):
        causal.paired_intervention(large, request)


def test_large_linear_coefficients_cannot_emit_infinite_simulation_outputs():
    m = model([node("N0", noise_value=noise(constant="1")),
               *[node(f"N{i}", parents=[(f"N{i-1}", 10**12)], time=i) for i in range(1, 12)]])
    request = causal.InterventionRequest(model_id=uuid4(), model_sha256="0" * 64,
        intervention={"N0": "2"}, outcomes=["N11"], samples=100, seed=1)
    with pytest.raises(CapacityExceeded, match="finite-state"):
        causal.paired_intervention(m, request)


@pytest.mark.asyncio
async def test_causal_definition_source_lineage_and_conditional_results_are_persisted_without_llm():
    ctx = ContextFixture(); quote = source(ctx, "The candidate slope from X to Y is negative two; identification requires separate assumptions.")
    value = chain().model_dump(mode="json")
    value["nodes"][1]["parents"][0]["coefficient"]["basis"] = basis(["source"])
    defined = await causal.perform(ctx, "causal.define", {"model": value, "sources": [quote.model_dump(mode="json")],
        "owner_approved": True, "review_note": "I reviewed the candidate graph and its structural assumptions."})
    row = ctx.store.records[UUID(defined["record_id"])]
    assert str(quote.source_id) in row["parents"]
    assert any(item["basis"]["status"] == "source_supported_assumption" and not item["causal_identification_verified"] for item in defined["source_support"])
    result = await causal.perform(ctx, "causal.intervene", {"model_id": defined["record_id"],
        "model_sha256": defined["model_sha256"], "intervention": {"X": "1"}, "outcomes": ["Z"], "samples": 100, "seed": 1})
    assert result["version"] == causal.INTERVENTION_VERSION and not ctx.router.calls
    assert defined["record_id"] in ctx.store.records[UUID(result["record_id"])]["parents"]
    assert ctx.consents == ["simulation", "simulation"]
    context = await causal.analysis_context(ctx, result["record_id"])
    assert context["verification"]["deterministic_replay_matches"] is True
    assert context["model"] == value and context["request"] == result["request"]
    assert "paired_preview" not in context["result"] and "summaries" in context["result"]
    ctx.store.withdrawn.add(quote.source_id)
    with pytest.raises(RecordUnavailable):
        await causal.perform(ctx, "causal.counterfactual", {"model_id": defined["record_id"],
            "model_sha256": defined["model_sha256"], "observations": {"X": "0", "Y": "5", "Z": "110"},
            "intervention": {"X": "5"}, "observation_description": "Complete synthetic observed unit."})


@pytest.mark.asyncio
async def test_causal_model_hash_and_source_change_cannot_be_silently_rebound():
    ctx = ContextFixture(); quote = source(ctx)
    defined = await causal.perform(ctx, "causal.define", {"model": chain().model_dump(mode="json"),
        "sources": [quote.model_dump(mode="json")], "owner_approved": True,
        "review_note": "I reviewed these explicit candidate assumptions."})
    request = {"model_id": defined["record_id"], "model_sha256": "0" * 64,
               "intervention": {"X": "1"}, "outcomes": ["Z"], "samples": 100, "seed": 1}
    with pytest.raises(ValueError, match="digest"):
        await causal.perform(ctx, "causal.intervene", request)
    ctx.store.records[quote.source_id]["payload"]["changed"] = True
    with pytest.raises(RecordUnavailable, match="changed"):
        await causal.perform(ctx, "causal.intervene", request | {"model_sha256": defined["model_sha256"]})
    assert len(ctx.store.writes) == 1


@pytest.mark.asyncio
async def test_causal_analysis_context_rejects_altered_results_and_replays_unit_counterfactual():
    ctx = ContextFixture()
    defined = await causal.perform(ctx, "causal.define", {"model": chain().model_dump(mode="json"),
        "owner_approved": True, "review_note": "I reviewed this explicit structural model."})
    result = await causal.perform(ctx, "causal.counterfactual", {"model_id": defined["record_id"],
        "model_sha256": defined["model_sha256"], "observations": {"X": "0", "Y": "5", "Z": "110"},
        "intervention": {"X": "5"}, "observation_description": "A complete observed synthetic unit."})
    context = await causal.analysis_context(ctx, result["record_id"])
    assert context["result"]["prediction"]["counterfactual"]["Z"] == "80"
    ctx.store.records[UUID(result["record_id"])]["payload"]["prediction"]["counterfactual"]["Z"] = "79"
    with pytest.raises(ValueError, match="deterministic request replay"):
        await causal.analysis_context(ctx, result["record_id"])


def test_causal_definition_needs_true_owner_approval_and_resolved_basis():
    payload = {"model": chain().model_dump(mode="json"), "owner_approved": False,
               "review_note": "I have not approved this assumption set."}
    with pytest.raises(ValidationError):
        causal.DefineRequest.model_validate(payload)
    payload["owner_approved"] = True
    payload["model"]["nodes"][0]["intercept"]["basis"] = basis(["unprovided"])
    with pytest.raises(ValidationError, match="Unknown source"):
        causal.DefineRequest.model_validate(payload)
