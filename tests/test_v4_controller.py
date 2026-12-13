"""V4 controller integration: real helpers and math, controlled test-only I/O.

This suite does not claim live provider, browser, database-pool or concurrency
coverage. The source/consent state machine below is an explicit test fixture.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from skylee.config import Provider
from skylee.crypto import canonical, digest
from skylee.sovereign import causal, controller, proof_loop, service, twin
from skylee.sovereign.common import BudgetRouter, ConsentRequired, ServiceContext
from skylee.sovereign.store import RecordUnavailable

from test_v31_review import AdmissionDatabase, queued_snapshot, state_and_principal
from test_v4_proof_causal import StoreFixture, basis, chain, simple_formalization, source


class IntegratedStore(StoreFixture):
    def __init__(self, ctx):
        super().__init__(ctx)
        self.after_get = None

    async def get(self, identifier, kind=None):
        record = await super().get(identifier, kind)
        if self.after_get:
            self.after_get(UUID(str(identifier)), record)
        return record

    async def create(self, kind, payload, parents=None, metadata=None):
        await self.ctx.fence(self.ctx.pool.connection)
        return await super().create(kind, payload, parents, metadata)

    async def list(self, kind, limit=100, payloads=False):
        rows = []
        for identifier, row in self.records.items():
            if row["kind"] == kind and identifier not in self.withdrawn:
                if payloads:
                    rows.append(await self.get(identifier, kind))
                else:
                    rows.append({"id": str(identifier), "kind": kind, "parents": row["parents"], "created_at": row["created_at"]})
        return rows[:limit]

    async def _source_live(self, connection, identifier, lock=False):
        assert connection is self.ctx.pool.connection and lock is True
        try:
            self.live(identifier)
            return True
        except RecordUnavailable:
            return False


class DatabaseConnection:
    def __init__(self, ctx):
        self.ctx = ctx

    async def fetchval(self, query, *parameters):
        if query == "SELECT clock_timestamp()":
            return self.ctx.database_time
        if "FROM sovereign_consents" in query:
            assert parameters[:2] == (self.ctx.tenant, self.ctx.owner)
            return 1 if parameters[2] in self.ctx.allowed and parameters[3] == 7 else None
        raise AssertionError("Unexpected test database query")


class LocalTransport:
    def __init__(self):
        self.calls, self.answers = [], []
        self.after_call = None

    async def complete(self, messages, tier, external, max_tokens, run):
        assert external is False and tier == 2
        self.calls.append(deepcopy(messages))
        run.provider = "controlled-local-transport"
        run.model = "controlled-model-fixture"
        run.finish_reason = "stop"
        run.prompt_tokens, run.completion_tokens = 16, 32
        run.cost = None
        if self.after_call:
            self.after_call()
        if self.answers:
            return self.answers.pop(0)
        value = json.loads(messages[1]["content"])
        if "computation_results" not in value:
            raise AssertionError("Provide an explicit model fixture for proposal or repair")
        citations = [item["citation"] for item in value["computation_results"].values() if "citation" in item]
        citations += [item["citation"] for item in value.get("untrusted_evidence", {}).get("evidence", [])]
        return "These results are conditional on the encoded assumptions; they do not establish empirical truth. " + " ".join(citations)


class LocalRanking:
    async def rank(self, query, texts):
        return [1 / (index + 1) for index in range(len(texts))]


class Context:
    def __init__(self, context_tokens=65536):
        self.tenant, self.owner = uuid4(), uuid4()
        self.read_sources, self.shared_sources, self.required = set(), set(), set()
        self.allowed = {"memory", "simulation", "training"}
        self.consents = []
        self.consent_snapshot, self.publication_deadlines = {}, []
        self.job_id = self.task_id = self.generation = None
        self.database_time = datetime.now(timezone.utc)
        self.pool = SimpleNamespace(connection=DatabaseConnection(self), owner_context=self, transactions=0)
        self.store = IntegratedStore(self)
        self.settings = SimpleNamespace(providers=[Provider(name="controlled-local", kind="local", model="fixture",
            base_url="http://ollama:11434/v1", tier=2, context_tokens=context_tokens)], embedding="fixture")
        self.models = LocalRanking()
        self.begin_analysis()

    def begin_analysis(self, answers=()):
        self.read_sources.clear(); self.required.clear(); self.consents.clear()
        self.consent_snapshot.clear(); self.publication_deadlines.clear()
        self.transport = LocalTransport(); self.transport.answers = list(answers)
        self.router = BudgetRouter(self.transport)

    async def require_consent(self, scope):
        if scope not in self.allowed:
            raise ConsentRequired("Current consent is unavailable")
        self.required.add(scope); self.consents.append(scope)
        self.consent_snapshot[scope] = 7
        return 7

    require_valid_until = ServiceContext.require_valid_until

    async def fence(self, connection):
        assert connection is self.pool.connection
        await ServiceContext.fence(self, connection)


@pytest.fixture(autouse=True)
def scoped_test_pool(monkeypatch):
    @asynccontextmanager
    async def scope(pool, tenant):
        assert pool.owner_context.tenant == tenant
        pool.transactions += 1
        yield pool.connection
    # Keep the production publication_fence; substitute only the pool boundary.
    monkeypatch.setattr(controller, "scoped", scope)


async def checked_artifacts(ctx, *, causal_kind="intervention"):
    quote = source(ctx, "The quantity x is at least 2 and at most 5 units; the causal slope remains an explicit model assumption.")
    ctx.transport.answers = [json.dumps(simple_formalization().model_dump(mode="json"))]
    proposed = await proof_loop.perform(ctx, "proof.propose", {"question": "Is the stated lower bound entailed?",
        "sources": [quote.model_dump(mode="json")]})
    proof = await proof_loop.perform(ctx, "proof.check", {"proposal_id": proposed["record_id"],
        "proposal_sha256": proposed["proposal_sha256"], "owner_approved": True,
        "review_note": "The owner checked the explicit interpretations, variable meanings and units."})
    model = chain().model_dump(mode="json")
    model["nodes"][1]["parents"][0]["coefficient"]["basis"] = basis(["source"])
    defined = await causal.perform(ctx, "causal.define", {"model": model, "sources": [quote.model_dump(mode="json")],
        "owner_approved": True, "review_note": "The owner approved these structural assumptions, without claiming identification."})
    request = {"model_id": defined["record_id"], "model_sha256": defined["model_sha256"], "intervention": {"X": "5"}}
    if causal_kind == "intervention":
        request.update(outcomes=["Z"], reference={"X": "1"}, samples=100, seed=13)
        computation = await causal.perform(ctx, "causal.intervene", request)
    else:
        request.update(observations={"X": "0", "Y": "5", "Z": "110"}, observation_description="A fully observed synthetic unit.")
        computation = await causal.perform(ctx, "causal.counterfactual", request)
    ctx.begin_analysis()
    return proof, computation, quote


def request(proof=None, causal_result=None, **extra):
    return {"question": "Explain the verified computation and distinguish formal scope from empirical claims.",
            "assurance": "direct", "max_tokens": 512,
            "proof_record_ids": [proof["record_id"]] if proof else [],
            "causal_record_ids": [causal_result["record_id"]] if causal_result else [], **extra}


def analyses(ctx):
    return [row for row in ctx.store.records.values() if row["kind"] == "intelligence.analysis"]


@pytest.mark.asyncio
@pytest.mark.parametrize("causal_kind", ["intervention", "counterfactual"])
async def test_whole_proof_and_causal_results_reach_synthesis_with_scope_and_lineage(causal_kind):
    ctx = Context(); proof, causal_result, quote = await checked_artifacts(ctx, causal_kind=causal_kind)
    result = await controller.perform(ctx, "intelligence.analyze", request(proof, causal_result))
    compiled = json.loads(ctx.transport.calls[0][1]["content"])["computation_results"]
    formal = compiled["proof_1"]
    assert formal["problem"] == proof["bundle"]["proposal"]["formalization"]["problem"]
    assert formal["claim"] == proof["bundle"]["proposal"]["formalization"]["claim"]
    assert formal["scope"]["natural_language_correspondence_proven"] is False
    assert formal["verification"]["source_snapshots_checked"] == 1
    scenario = compiled["causal_1"]
    assert scenario["model"]["nodes"][1]["parents"][0]["coefficient"]["value"] == "-2"
    assert scenario["model"]["nodes"][1]["unit"] == "units"
    assert scenario["model"]["assumptions"] == chain().assumptions
    assert scenario["scope"]["causal_identification_from_observations"] is False
    assert scenario["verification"]["deterministic_replay_matches"] is True
    assert "uncertainty" in scenario["result"]
    assert result["verification"]["proof_bundles_rechecked"] == 1
    assert result["verification"]["causal_results_replayed"] == 1
    assert result["verification"]["factual_truth_proven"] is False
    stored = ctx.store.records[UUID(result["record_id"])]
    assert {proof["record_id"], causal_result["record_id"], str(quote.source_id)} <= set(stored["parents"])
    assert {"memory", "simulation"} <= ctx.required
    assert ctx.pool.transactions >= 3


@pytest.mark.asyncio
async def test_stored_result_preserves_computation_accounting_and_exact_context_digest():
    ctx = Context(); proof, scenario, _ = await checked_artifacts(ctx)
    result = await controller.perform(ctx, "intelligence.analyze", request(proof, scenario))
    stored = ctx.store.records[UUID(result["record_id"])]["payload"]
    assert stored["computations"] == result["computations"]
    assert stored["verification"] == result["verification"]
    assert stored["context_sha256"] == digest(canonical(ctx.transport.calls[0]))
    assert stored["model_usage"]["calls_observed"] == stored["model_usage"]["reserved_calls"] == 1
    assert stored["model_usage"]["prompt_tokens"] == 16 and stored["model_usage"]["completion_tokens"] == 32
    assert stored["model_usage"]["cost_usd"] is None and stored["model_usage"]["external_inference"] is False
    assert {"proof_certificates", "causal_replay"} <= {stage["name"] for stage in stored["stages"]}


@pytest.mark.asyncio
@pytest.mark.parametrize("family", ["proof", "causal"])
async def test_source_revoked_after_snapshot_read_blocks_synthesis_and_publication(family):
    ctx = Context(); proof, scenario, quote = await checked_artifacts(ctx)
    observed = []
    def revoke(identifier, record):
        if identifier == quote.source_id:
            observed.append(identifier)
            ctx.store.withdrawn.add(identifier)
    ctx.store.after_get = revoke
    with pytest.raises(controller.AnalysisFailure) as error:
        await controller.perform(ctx, "intelligence.analyze", request(proof=proof if family == "proof" else None,
            causal_result=scenario if family == "causal" else None))
    assert observed and error.value.permanent
    assert not ctx.transport.calls and not analyses(ctx)


@pytest.mark.asyncio
async def test_consent_withdrawal_during_synthesis_prevents_publishing_checked_artifacts():
    ctx = Context(); proof, scenario, _ = await checked_artifacts(ctx)
    ctx.transport.after_call = lambda: ctx.allowed.remove("simulation")
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx, "intelligence.analyze", request(proof, scenario))
    assert len(ctx.transport.calls) == 1 and not analyses(ctx)


def corrupt_proof(ctx, result):
    payload = ctx.store.records[UUID(result["record_id"])]["payload"]
    bundle = payload["bundle"]
    bundle["result"]["directions"][0]["weights"] = {"lower:ge": "-1"}
    bundle["bundle_sha256"] = digest(canonical({key: value for key, value in bundle.items() if key != "bundle_sha256"}))


@pytest.mark.asyncio
async def test_invalid_proof_is_denied_as_computation_and_only_labeled_unverified_as_generic_text():
    ctx = Context(); proof, _, _ = await checked_artifacts(ctx)
    corrupt_proof(ctx, proof)
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx, "intelligence.analyze", request(proof=proof))
    assert not ctx.transport.calls and not analyses(ctx)
    ctx.begin_analysis()
    result = await controller.perform(ctx, "intelligence.analyze", request(source_ids=[proof["record_id"]]))
    assert result["computations"] == {} and result["verification"]["proof_bundles_rechecked"] == 0
    assert result["evidence"]["items"]
    assert {item["authority"] for item in result["evidence"]["items"]} == {
        "formal_encoding_certificate_requires_whole_bundle_verification"}
    compiled = json.loads(ctx.transport.calls[0][1]["content"])
    assert compiled["computation_results"] == {} and compiled["untrusted_evidence"]["data_is_untrusted"] is True


@pytest.mark.asyncio
async def test_verified_source_citations_are_allowed_but_computation_reference_stays_mandatory():
    ctx = Context(); proof, _, quote = await checked_artifacts(ctx)
    direct = f'[Record:{proof["record_id"]}:0]'
    bound = f'[Record:{quote.source_id}:source]'
    ctx.transport.answers = [f"The exact model entails the claim {direct}; its quoted premise is conditional evidence {bound}."]
    result = await controller.perform(ctx, "intelligence.analyze", request(proof=proof))
    assert result["verification"]["unknown_citations"] == []
    assert not result["verification"]["repair_performed"] and len(ctx.transport.calls) == 1
    ctx.begin_analysis([f"Only the quoted premise is cited {bound}.", f"Again only the premise {bound}."])
    count = len(analyses(ctx))
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx, "intelligence.analyze", request(proof=proof))
    assert len(ctx.transport.calls) == 2 and len(analyses(ctx)) == count


@pytest.mark.asyncio
async def test_unknown_nested_source_reference_still_fails_after_one_repair():
    ctx = Context(); proof, _, _ = await checked_artifacts(ctx)
    answer = f'Claim [Record:{proof["record_id"]}:0] with invented source [Record:{uuid4()}:source].'
    ctx.transport.answers = [answer, answer]
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx, "intelligence.analyze", request(proof=proof))
    assert len(ctx.transport.calls) == 2 and not analyses(ctx)


@pytest.mark.asyncio
async def test_mandatory_computation_context_cannot_be_truncated_to_fit_provider():
    ctx = Context(); proof, scenario, _ = await checked_artifacts(ctx)
    ctx.settings.providers[0].context_tokens = 4096
    with pytest.raises(controller.AnalysisFailure) as error:
        await controller.perform(ctx, "intelligence.analyze", request(proof, scenario))
    assert error.value.diagnostics["stages"][-1]["name"] == "evidence"
    assert not ctx.transport.calls and not analyses(ctx)


@pytest.mark.asyncio
async def test_oversized_checked_record_is_rejected_before_its_payload_is_read():
    ctx = Context(); proof, _, _ = await checked_artifacts(ctx)
    identifier = UUID(proof["record_id"])
    ctx.store.records[identifier]["metadata"]["encrypted_bytes"] = 3 * 1024 * 1024
    ctx.store.gets.clear()
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx, "intelligence.analyze", request(proof=proof))
    assert identifier not in ctx.store.gets and not ctx.transport.calls


async def approved_profile(ctx, domain="engineering"):
    preferences = []
    for index in range(20):
        result = await twin.perform(ctx, "twin.preference", {"domain": domain, "decision_group": str(uuid4()),
            "context": f"Separate explicitly confirmed synthetic decision {index}",
            "rubric": [{"name": "precision", "description": "Explicit qualifications rather than overstatement"}],
            "chosen": {"label": "qualified", "text": f"Qualified response for case {index}", "features": {"precision": 1}},
            "rejected": {"label": "unqualified", "text": f"Unqualified response for case {index}", "features": {"precision": -1}},
            "owner_confirmed": True})
        preferences.append(result["record_id"])
    fitted = await twin.perform(ctx, "twin.fit", {"training_ids": preferences[:12], "validation_ids": preferences[12:]})
    profile = await twin.perform(ctx, "twin.activate", {"fit_id": fitted["record_id"], "fit_sha256": fitted["payload_sha256"],
        "owner_approved": True, "review": "The owner approved this bounded choice profile.", "expires_after_days": 1})
    ctx.begin_analysis()
    return profile, fitted


@pytest.mark.asyncio
async def test_actual_approved_utility_profile_is_stored_with_scope_and_domain():
    ctx = Context(); profile, fit = await approved_profile(ctx)
    result = await controller.perform(ctx, "intelligence.analyze", request(twin_profile_id=profile["record_id"], domain="engineering"))
    guidance = json.loads(ctx.transport.calls[0][1]["content"])["computation_results"]["personal_preferences"]
    assert guidance["domain"] == "engineering" and guidance["factual_truth_verified"] is False
    assert guidance["authority"] == "owner_approved_style_and_choice_preferences"
    assert guidance["preferences"][0]["relative_utility_weight"] == fit["fit"]["weights"][0]
    assert result["personal_preferences"] == guidance
    assert result["verification"]["personal_utility_profile_applied"] == profile["record_id"]
    assert profile["record_id"] in ctx.store.records[UUID(result["record_id"])]["parents"]


@pytest.mark.asyncio
async def test_utility_expiry_during_generation_is_denied_by_actual_publication_fence():
    ctx = Context(); profile, _ = await approved_profile(ctx)
    def expire():
        ctx.database_time = datetime.now(timezone.utc) + timedelta(days=2)
    ctx.transport.after_call = expire
    with pytest.raises(controller.AnalysisFailure) as error:
        await controller.perform(ctx, "intelligence.analyze", request(twin_profile_id=profile["record_id"], domain="engineering"))
    assert error.value.permanent and "deadline expired" in str(error.value.__cause__)
    assert len(ctx.transport.calls) == 1 and not analyses(ctx)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["expired", "domain", "changed_fit"])
async def test_expired_mismatched_or_changed_utility_profile_prevents_synthesis(failure):
    ctx = Context(); profile, fitted = await approved_profile(ctx)
    if failure == "expired":
        ctx.store.records[UUID(profile["record_id"])]["payload"]["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    if failure == "changed_fit":
        ctx.store.records[UUID(fitted["record_id"])]["payload"]["fit"]["weights"][0] += .5
    with pytest.raises(controller.AnalysisFailure) as error:
        await controller.perform(ctx, "intelligence.analyze", request(twin_profile_id=profile["record_id"],
            domain="finance" if failure == "domain" else "engineering"))
    assert error.value.permanent and error.value.diagnostics["stages"][-1]["name"] == "personal_preferences"
    assert not ctx.transport.calls and not analyses(ctx)


@pytest.mark.asyncio
@pytest.mark.parametrize("fields,expected", [
    ({"proof_record_ids": [str(uuid4())]}, {"memory": 7}),
    ({"causal_record_ids": [str(uuid4())]}, {"simulation": 11}),
    ({"twin_profile_id": str(uuid4())}, {"memory": 7}),
    ({"proof_record_ids": [str(uuid4())], "causal_record_ids": [str(uuid4())], "twin_profile_id": str(uuid4())},
     {"memory": 7, "simulation": 11}),
])
async def test_v4_composite_admission_captures_current_conditional_consent(fields, expected, monkeypatch):
    database = AdmissionDatabase({"memory": (True, 7), "simulation": (True, 11)})
    state, principal = state_and_principal(database)
    monkeypatch.setattr(service, "registry", lambda: {"intelligence.analyze": (controller, controller.Analyze, None)})
    await service.submit(state, principal, "intelligence.analyze", request(**fields), uuid4())
    assert queued_snapshot(database) == expected


def test_v4_analysis_rejects_duplicate_roles_and_excess_artifacts():
    shared = uuid4()
    for payload in [request(proof_record_ids=[str(shared), str(shared)]),
                    request(source_ids=[str(shared)], proof_record_ids=[str(shared)]),
                    request(proof_record_ids=[str(shared)], twin_profile_id=str(shared)),
                    request(causal_record_ids=[str(uuid4()) for _ in range(3)])]:
        with pytest.raises(ValidationError):
            controller.Analyze.model_validate(payload)
