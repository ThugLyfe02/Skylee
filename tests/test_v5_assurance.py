"""Actual bounded algorithms and explicit state/transport interface fixtures.

No provider is contacted. SQL fixtures exercise application contracts, not a
PostgreSQL engine; database integration is separately qualified by the root suite.
"""
import base64
from contextlib import asynccontextmanager
import copy
from datetime import datetime, timedelta, timezone
from email.message import Message
from fractions import Fraction
import hashlib
import io
import json
import math
import socket
import threading
from types import SimpleNamespace
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from skylee.crypto import Vault, canonical, context as aad, digest
from skylee.sovereign import assurance_state as state, bounty, forensics, narrative, privacy_lab as privacy
from skylee.sovereign.common import ServiceContext
from skylee.sovereign.frontier_common import Quote, sha
from skylee.sovereign.store import RecordUnavailable
from skylee.sovereign.threshold_vault import public_key, sign_message


class Store:
    def __init__(self,ctx):self.ctx,self.rows,self.events,self.created=ctx,{},[],[]
    def put(self,kind,payload,parents=(),metadata=None):
        rid=uuid4();self.rows[rid]={"id":str(rid),"kind":kind,"payload":copy.deepcopy(payload),
            "metadata":metadata or {},"parents":[str(x) for x in parents]};return rid
    def file(self,raw,mime="application/json"):
        rid=self.put("source.file",{"text":raw.decode(errors="replace")})
        self.rows[rid].update(raw=raw,mime=mime);return rid
    def live(self,rid,seen=None):
        rid=UUID(str(rid));seen=set() if seen is None else seen
        if rid in seen:return False
        seen=seen|{rid};row=self.rows.get(rid)
        return bool(row and not row.get("withdrawn") and all(self.live(x,seen) for x in row["parents"]))
    async def _source_live(self,db,rid,lock=False):return self.live(rid)
    async def describe(self,rid,kind=None):
        rid=UUID(str(rid));self.events.append(("describe",rid))
        if not self.live(rid):raise RecordUnavailable("Source unavailable")
        row=self.rows[rid]
        if kind is not None and row["kind"]!=kind:raise RecordUnavailable("Wrong source kind")
        value={"payload":row["payload"],"metadata":row["metadata"]}
        meta={"encrypted_bytes":len(canonical(value))+512}
        if row["kind"]=="source.file":meta.update(size_bytes=len(row["raw"]),sha256=hashlib.sha256(row["raw"]).hexdigest(),
            mime_type=row["mime"],parsed_encrypted_bytes=len(canonical(row["payload"]))+100,state="ready")
        self.ctx.read_sources.add(rid)
        return {"id":str(rid),"kind":row["kind"],"parents":row["parents"],"content_hash":digest(canonical(value)),"metadata":meta}
    async def get(self,rid,kind=None):
        rid=UUID(str(rid));await self.describe(rid,kind);self.events.append(("get",rid));return copy.deepcopy(self.rows[rid])
    async def create(self,kind,payload,parents=None,metadata=None):
        for parent in parents or []:await self.describe(parent)
        rid=self.put(kind,payload,parents or [],metadata);self.created.append(rid);self.ctx.read_sources.add(rid);return rid


def ctx():
    settings=SimpleNamespace(mode="local",master=base64.urlsafe_b64encode(b"v"*32).decode(),
        privacy_policies=[],bounty_policies=[])
    c=ServiceContext(tenant=uuid4(),owner=uuid4(),settings=settings,models=None,router=None,
        vault=Vault(settings),pool=None,storage=None)
    c.store=Store(c);c.revisions={}
    async def require(scope):
        revision=c.revisions.get(scope,1)
        if scope in c.consent_snapshot and c.consent_snapshot[scope]!=revision:raise PermissionError("Consent changed")
        c.consent_snapshot[scope]=revision;return revision
    async def file_bytes(rid):
        c.store.events.append(("download",UUID(str(rid))));return c.store.rows[UUID(str(rid))]["raw"]
    c.require_consent,c.file_bytes=require,file_bytes
    return c


def quote(c,text):
    rid=c.store.put("public_source",{"text":text})
    return Quote(source_id=rid,payload_sha256=sha({"text":text}),pointer="/text",start=0,text=text)


def benford_request(**changes):
    value=dict(file_id=uuid4(),measurement_kind="measured_quantity",generative_basis="A multiplicative measurement process across several scales.",
        naturally_spans_magnitudes=True,owner_reviewed_eligibility=True)
    value.update(changes);return forensics.Benford(**value)


def test_benford_actual_distribution_and_known_deviation():
    values=[10**(4*i/1000) for i in range(1000)]
    fit=forensics.benford(values,benford_request())
    assert fit["eligible_for_this_diagnostic"] and fit["null_model_tail_probability"]>.9
    assert sum(x["count"] for x in fit["digits"])==1000
    skew=forensics.benford([100]*100+[10000]*100,benford_request())
    assert skew["null_model_tail_probability"]<1e-10
    assert not skew["eligibility_is_proven"]


@pytest.mark.parametrize("changes",[{"measurement_kind":"assigned_identifier"},{"naturally_spans_magnitudes":False},
                                  {"owner_reviewed_eligibility":False}])
def test_benford_ineligible_data_has_no_misleading_null_probability(changes):
    report=forensics.benford([100]*100+[10000]*100,benford_request(**changes))
    assert not report["eligible_for_this_diagnostic"] and report["null_model_tail_probability"] is None
    assert report["pearson_statistic"] is None


def test_benford_exclusions_small_sample_and_numeric_caps():
    result=forensics.benford([0,-1,1,10,100],benford_request())
    assert result["excluded_zero_count"]==result["excluded_negative_count"]==1
    assert result["sample_count"]==3 and not result["eligible_for_this_diagnostic"]
    for value in (True,"NaN","1,000","1e999",float("inf")):
        with pytest.raises(ValueError):forensics.number(value)


def test_hedging_and_style_changes_do_not_identify_an_author():
    before=("The plan may work, but it might need changes. Perhaps the result is uncertain. ")*12
    after=("The plan works. The result is recorded with the method and the evidence. ")*12
    result=forensics.style_change(before,after)
    assert result["changes"]["hedges_per_1000_words"]<0
    assert 0<=result["function_word_jensen_shannon_nats"]<=math.log(2)
    assert not result["author_identification_performed"]
    with pytest.raises(ValueError):forensics.style_change("Too short.",after)


def test_pdf_current_structure_and_actual_incremental_xref(tmp_path):
    import pymupdf
    target=tmp_path/"source.pdf"
    with pymupdf.open() as pdf:
        page=pdf.new_page();page.insert_text((40,60),"The amount remains 125.50.")
        pdf.set_metadata({"creator":"fixture"});pdf.save(target)
    with pymupdf.open(target) as pdf:
        pdf.set_metadata({"producer":"second fixture"});pdf.saveIncr()
    result=forensics.pdf_structure(target.read_bytes())
    assert result["pages"]==1 and result["incremental_update_indicator"]
    assert result["startxref_marker_count"]>=2 and result["metadata"]["producer"]=="second fixture"
    assert not result["historical_objects_extracted"] and not result["hidden_text_returned"]
    assert "125.50" not in json.dumps(result)


@pytest.mark.asyncio
async def test_pdf_resource_worker_executes_real_bounded_parser():
    import pymupdf
    with pymupdf.open() as pdf:
        pdf.new_page().insert_text((40,60),"Visible report only.")
        raw=pdf.tobytes()
    c=ctx();rid=c.store.file(raw,"application/pdf")
    result=await forensics.perform(c,"forensics.pdf_structure",{"file_id":str(rid)})
    assert result["file_sha256"]==hashlib.sha256(raw).hexdigest()
    assert result["parser_resource_limits"]["memory_bytes"]==1024**3
    assert result["pages"]==1 and result["security_sandbox"] is False


@pytest.mark.asyncio
async def test_numeric_drift_binds_full_literals_and_keeps_units_separate():
    c=ctx();a=quote(c,"Revenue was 100.00 USD.");b=quote(c,"Revenue was 120.00 USD.");d=quote(c,"Revenue was 100.00 EUR.")
    rows=[dict(metric="revenue",period="2025",unit=unit,evidence=q.model_dump(mode="json"),literal=value,offset=q.text.index(value))
        for q,value,unit in ((a,"100.00","USD"),(b,"120.00","USD"),(d,"100.00","EUR"))]
    result=await forensics.perform(c,"forensics.numeric_drift",{"statements":rows})
    groups={x["unit"]:x for x in result["groups"]}
    assert groups["USD"]["cross_source_difference_above_tolerance"]
    assert not groups["EUR"]["cross_source_difference_above_tolerance"]
    assert groups["USD"]["absolute_difference"]=="20.00" and not result["deception_or_intent_verdict"]
    q=quote(c,"Revenue was 1,000 USD.")
    with pytest.raises(ValueError):forensics.NumericStatement(metric="r",period="p",unit="u",evidence=q,literal="1",offset=q.text.index("1"))


@pytest.mark.asyncio
async def test_completeness_is_explicit_literal_scope_and_source_withdrawal_fails():
    c=ctx();q=quote(c,"The contract contains a termination clause.")
    request={"evidence":[q.model_dump(mode="json")],"rubric_name":"owner checklist",
        "criteria":[{"key":"termination","description":"Termination provision","any_phrases":["termination"]},
                    {"key":"payment","description":"Payment provision","any_phrases":["payment"]}]}
    result=await forensics.perform(c,"forensics.completeness",request)
    assert result["required_literal_matches"]==1 and not result["semantic_completeness_proven"]
    c.store.rows[q.source_id]["withdrawn"]=True
    with pytest.raises(RecordUnavailable):await forensics.perform(c,"forensics.completeness",request)


@pytest.mark.asyncio
async def test_oversized_source_is_denied_before_forensic_download():
    c=ctx();rid=c.store.file(b"x"*(2*1024*1024+1))
    request=benford_request(file_id=rid).model_dump(mode="json")
    with pytest.raises(ValueError):await forensics.perform(c,"forensics.benford",request)
    assert all(event!="download" for event,_ in c.store.events)


@pytest.mark.asyncio
async def test_source_mime_is_admitted_before_download():
    c=ctx();rid=c.store.file(b"private binary bytes","application/octet-stream")
    with pytest.raises(ValueError):await state.selected_file(c,rid,{"application/json"},1024)
    assert all(event!="download" for event,_ in c.store.events)


@pytest.mark.asyncio
async def test_narrative_real_binding_owner_review_and_replay():
    c=ctx();q=quote(c,"The report asserts that demand increased.")
    captured=[]
    async def structured(messages,**kwargs):
        captured.extend(messages)
        return narrative.Proposal(items=[narrative.Item(evidence_index=0,offset=0,exact_text=q.text,
            category="asserted_fact",interpretation="A claim about demand.",uncertainty="The supplied passage does not verify the demand data.")])
    c.router=SimpleNamespace(structured=structured)
    proposed=await narrative.perform(c,"narrative.propose",{"evidence":[q.model_dump(mode="json")],"question":"Separate claims and rhetoric."})
    assert q.text not in captured[0]["content"] and q.text in captured[1]["content"]
    assert proposed["items"][0]["source_exact"] and not proposed["items"][0]["factual_truth_verified"]
    reviewed=await narrative.perform(c,"narrative.review",{"proposal_id":proposed["record_id"],"proposal_sha256":proposed["payload_sha256"],
        "owner_reviewed":True,"decisions":[{"item_index":0,"accepted":True,"category":"asserted_fact","owner_note":"Retain as an unverified source assertion."}],
        "expires_at":(datetime.now(timezone.utc)+timedelta(days=1)).isoformat()})
    replay=await narrative.analysis_context(c,reviewed["record_id"])
    assert len(replay["items"])==1 and not replay["factual_truth_verified"] and c.publication_deadlines
    c.store.rows[q.source_id]["withdrawn"]=True
    with pytest.raises(RecordUnavailable):await narrative.analysis_context(c,reviewed["record_id"])


def test_narrative_rejects_invented_or_partial_source_coverage():
    c=ctx();a=quote(c,"Exact source text.");b=quote(c,"Another exact source.")
    model=narrative.Proposal(items=[narrative.Item(evidence_index=0,offset=0,exact_text="Invented",category="rhetoric",interpretation="test",uncertainty="test")])
    with pytest.raises(ValueError):narrative.bind_items(model,[a],[{"citation":"a"}])
    model.items[0].exact_text=a.text
    with pytest.raises(ValueError):narrative.bind_items(model,[a,b],[{"citation":"a"},{"citation":"b"}])


def privacy_fixture(c,size=5,budget=1000000):
    members=[uuid4() for _ in range(size)]
    raw=json.dumps({"members":[{"member_id":str(x),"value":i-1} for i,x in enumerate(members)]},separators=(",",":")).encode()
    policy=privacy.PrivacyPolicy(dataset_id=uuid4(),tenant_id=c.tenant,owner_id=c.owner,source_sha256=hashlib.sha256(raw).hexdigest(),
        public_members=members,membership_sha256=sha(sorted(map(str,members))),bin_edges=[0,2,4],epsilon_budget_micros=budget,
        public_membership_confirmed=True,approval_sha256="a"*64,expires=datetime.now(timezone.utc)+timedelta(days=1))
    c.settings.privacy_policies=[policy];return raw,policy


def test_exact_integer_dp_likelihood_ratios_for_all_small_neighbor_outputs():
    epsilon=1000000;n=3
    before=[privacy.count_weights(x,n,epsilon) for x in (3,0)]
    after=[privacy.count_weights(x,n,epsilon) for x in (2,1)]
    theoretical=Fraction(5000000,4000000)**4
    for i in range(n+1):
        for j in range(n+1):
            p=Fraction(before[0][i],sum(before[0]))*Fraction(before[1][j],sum(before[1]))
            q=Fraction(after[0][i],sum(after[0]))*Fraction(after[1][j],sum(after[1]))
            assert p>0 and q>0 and p/q<=theoretical and q/p<=theoretical
    assert float(theoretical)<math.exp(epsilon/1000000)


def test_integer_sampler_boundaries_and_percentile_postprocessing(monkeypatch):
    monkeypatch.setattr(privacy.secrets,"randbelow",lambda n:0)
    report=privacy.make_release([3,2],[0,2,4],500000,"public-dataset")
    assert report["noisy_counts"]==[0,0] and report["empty_noisy_histogram_used_public_uniform_fallback"]
    assert report["privacy"]["delta"]==0 and len(report["binned_percentiles"])==5
    monkeypatch.setattr(privacy.secrets,"randbelow",lambda n:n-1)
    assert privacy.make_release([3,2],[0,2,4],500000,"public-dataset")["noisy_counts"]==[5,5]


def test_private_cohort_requires_one_enrolled_value_per_public_member():
    c=ctx();raw,policy=privacy_fixture(c)
    assert privacy.cohort_counts(raw,policy)==[3,2]
    value=json.loads(raw);value["members"][1]["member_id"]=value["members"][0]["member_id"]
    altered=json.dumps(value).encode();policy=policy.model_copy(update={"source_sha256":hashlib.sha256(altered).hexdigest()})
    with pytest.raises(ValueError,match="Duplicate"):privacy.cohort_counts(altered,policy)
    c.settings.privacy_policies=[policy,policy.model_copy(update={"dataset_id":uuid4()})]
    with pytest.raises(ValueError,match="overlapping"):privacy.policies(c.settings)


def test_private_cohort_rejects_oversized_json_integer_before_float_coercion():
    c=ctx();raw,policy=privacy_fixture(c)
    value=json.loads(raw);value["members"][0]["value"]=10**399
    altered=json.dumps(value).encode()
    policy=policy.model_copy(update={"source_sha256":hashlib.sha256(altered).hexdigest()})
    with pytest.raises(ValueError,match="finite scalars"):
        privacy.cohort_counts(altered,policy)


@pytest.mark.asyncio
async def test_local_shards_never_send_inverse_mapping_to_model():
    c=ctx();q=quote(c,"Alice reviewed the report and requested a concise summary.")
    plan=await privacy.perform(c,"privacy.shard_plan",{"evidence":[q.model_dump(mode="json")],"redactions":[
        {"evidence_index":0,"start":0,"end":5,"label":"NAME"}],"local_task":"summarize"})
    assert "Alice" not in json.dumps(plan) and not plan["tokenization_is_encryption"]
    approved=await privacy.perform(c,"privacy.shard_approve",{"plan_id":plan["record_id"],"plan_sha256":plan["payload_sha256"],
        "owner_reviewed_sanitized_text":True,"review":"I reviewed the actual sanitized text.",
        "expires_at":(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()})
    seen=[]
    async def complete(messages,**kwargs):seen.extend(messages);assert kwargs["external"] is False;return "A concise local summary."
    c.router=SimpleNamespace(complete=complete)
    result=await privacy.perform(c,"privacy.shard_run",{"approval_id":approved["record_id"]})
    assert "Alice" not in json.dumps(seen) and not result["raw_mapping_sent_to_model"]
    assert "⟪PRIVATE_" in seen[1]["content"]
    c.revisions["memory"]=2
    with pytest.raises(PermissionError):await privacy.perform(c,"privacy.shard_run",{"approval_id":approved["record_id"]})


def test_shard_redaction_overlap_and_marker_injection_fail():
    c=ctx();q=quote(c,"Alice and Bob")
    request=privacy.ShardPlan(evidence=[q],local_task="summarize",redactions=[
        privacy.Redaction(evidence_index=0,start=0,end=5,label="A"),privacy.Redaction(evidence_index=0,start=4,end=8,label="B")])
    with pytest.raises(ValueError,match="overlap"):privacy.sanitize_shards(request)
    request=privacy.ShardPlan(evidence=[quote(c,"Injected ⟪PRIVATE_example⟫")],local_task="summarize")
    with pytest.raises(ValueError,match="reserved"):privacy.sanitize_shards(request)


class DB:
    """Minimal stateful interface fixture; production SQL remains separately tested."""
    def __init__(self,c):self.ctx,self.budgets,self.members,self.releases,self.records,self.bounties=c,{}, {},{}, {},{}
    async def execute(self,query,*a):
        if query.startswith("INSERT INTO assurance_dp_budgets"):
            self.budgets.setdefault(a[2],dict(binding_sha256=a[3],budget_micros=a[4],spent_micros=0))
        elif query.startswith("INSERT INTO assurance_dp_members"):
            for member in a[2]:self.members.setdefault(member,a[3])
        elif query.startswith("INSERT INTO sovereign_records"):
            self.records[a[1]]={"envelope":a[4]}
            value=self.ctx.vault.open(a[4],aad(a[0],a[2],a[1],"sovereign"))
            self.ctx.store.rows[a[1]]={"id":str(a[1]),"kind":a[3],**value,"parents":[str(x) for x in a[6]]}
        elif query.startswith("INSERT INTO assurance_dp_releases"):
            self.releases[(a[2],a[3])]={"record_id":a[5]}
        elif query.startswith("UPDATE assurance_bounties"):
            self.bounties[a[2]].update(state=a[3],receipt_sequence=a[4],receipt_sha256=a[5],receipt_record_id=a[6],provider_receipt_id=a[7])
        else:raise AssertionError(query)
    async def fetchrow(self,query,*a):
        if "FROM assurance_dp_budgets" in query:return self.budgets.get(a[2])
        if "FROM assurance_dp_releases" in query:return self.releases.get((a[2],a[3]))
        if "FROM sovereign_records" in query:return self.records.get(a[2])
        if "FROM assurance_bounties" in query:return self.bounties.get(a[2])
        raise AssertionError(query)
    async def fetchval(self,query,*a):
        if query.startswith("SELECT append_audit"):return 1
        if query=="SELECT clock_timestamp()":return datetime.now(timezone.utc)
        if "FROM sovereign_consents" in query:return True
        if "count(*) FROM assurance_dp_members" in query:return sum(self.members.get(x)==a[3] for x in a[2])
        if query.startswith("UPDATE assurance_dp_budgets"):
            row=self.budgets[a[2]]
            if row["spent_micros"]+a[3]>row["budget_micros"]:return None
            row["spent_micros"]+=a[3];return row["spent_micros"]
        if query.startswith("INSERT INTO assurance_bounties"):
            if a[2] in self.bounties or a[11]<=datetime.now(timezone.utc):return None
            self.bounties[a[2]]=dict(id=a[2],approval_id=a[3],provider_id=a[4],request_sha256=a[6],request_cipher=a[7],
                receipt_key=a[8],max_amount_minor=a[9],currency=a[10],state="unknown",receipt_sequence=0,receipt_sha256=None,
                provider_receipt_id=None,created_at=datetime.now(timezone.utc));return a[2]
        raise AssertionError(query)


@pytest.mark.asyncio
async def test_dp_spending_and_saved_output_reuse_are_in_one_commit(monkeypatch):
    c=ctx();raw,policy=privacy_fixture(c,budget=1000000);file_id=c.store.file(raw);db=DB(c)
    payload=dict(dataset_id=str(policy.dataset_id),file_id=str(file_id),epsilon_micros=600000,
        curator_authorized=True,publication_approved=True)
    pending=await privacy.perform(c,"privacy.benchmark",payload)
    assert pending["state"]=="pending_atomic_privacy_release" and not c.store.created
    calls=[];original=privacy.make_release
    def spy(*a):calls.append(1);return original(*a)
    monkeypatch.setattr(privacy,"make_release",spy)
    effect=c.pending_effects[-1]
    result=await state.commit(c,db,effect,pending)
    repeat=await state.commit(c,db,effect,pending)
    assert len(calls)==1 and repeat["reused_release"] and result["noisy_counts"]==repeat["noisy_counts"]
    assert db.budgets[policy.dataset_id]["spent_micros"]==600000
    assert len(db.members)==len(policy.public_members)
    assert policy.source_sha256 not in json.dumps(result)
    with pytest.raises(ValueError,match="exhausted"):
        await state.commit(c,db,(*effect[:-1],500000),pending)
    assert len(calls)==1


@pytest.mark.asyncio
async def test_dp_member_budget_cannot_be_reset_with_new_dataset_identity():
    c=ctx();raw,policy=privacy_fixture(c);file_id=c.store.file(raw);db=DB(c)
    first=("assurance_dp_release",policy.model_dump(mode="json"),file_id,[3,2],500000)
    await state.commit(c,db,first,{})
    replacement=policy.model_copy(update={"dataset_id":uuid4()});c.settings.privacy_policies=[replacement]
    with pytest.raises(ValueError,match="lifetime"):
        await state.commit(c,db,("assurance_dp_release",replacement.model_dump(mode="json"),file_id,[3,2],500000),{})


def bounty_policy(c,key):
    return bounty.BountyPolicy(provider_id="fixture",tenant_id=c.tenant,owner_id=c.owner,
        origin="https://tasks.example.com",path="/v1/tasks",approval_sha256="b"*64,
        expires=datetime.now(timezone.utc)+timedelta(days=1),currency="USD",max_amount_minor=500,
        idempotency_supported=True,receipt_signing_key=public_key(key))


async def approved_task(c,key):
    c.settings.bounty_policies=[bounty_policy(c,key)]
    source=c.store.put("public_source",{"text":"Internal selected source, never automatically exported."})
    task=await bounty.perform(c,"bounty.prepare",dict(source_ids=[str(source)],title="Public mathematics task",
        sanitized_task="Check the supplied public algebraic identity with a worked derivation.",
        acceptance_criteria=["Include reproducible arithmetic."],max_amount_minor=250,currency="USD"))
    approval=await bounty.perform(c,"bounty.approve",dict(task_id=task["record_id"],task_sha256=task["payload_sha256"],
        provider_id="fixture",owner_approved_dispatch_and_budget=True,public_release_reviewed=True,
        review="I reviewed exact disclosure and maximum spend.",expires_at=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()))
    return task,approval


@pytest.mark.asyncio
async def test_bounty_reserves_unknown_before_network_and_never_resends(monkeypatch):
    c=ctx();key=Ed25519PrivateKey.generate();task,approval=await approved_task(c,key);db=DB(c)
    @asynccontextmanager
    async def scoped(pool,tenant):assert tenant==c.tenant;yield db
    monkeypatch.setattr(state,"scoped",scoped);monkeypatch.setattr(bounty,"scoped",scoped)
    calls=[]
    async def unavailable(policy,body):
        calls.append(body)
        assert len(db.bounties)==1 and next(iter(db.bounties.values()))["state"]=="unknown"
        assert "Internal selected source" not in json.dumps(body)
        raise TimeoutError("test transport lost response")
    monkeypatch.setattr(bounty,"send_once",unavailable)
    first=await bounty.perform(c,"bounty.dispatch",{"approval_id":approval["record_id"]})
    second=await bounty.perform(c,"bounty.dispatch",{"approval_id":approval["record_id"]})
    assert first["state"]==second["state"]=="unknown" and len(calls)==1 and not second["new_network_attempt"]


def receipt_envelope(key,row,**changes):
    value=dict(protocol="skylee.bounty.receipt.v1",dispatch_id=str(row["id"]),request_sha256=row["request_sha256"],
        provider_receipt_id="provider-test-1",sequence=1,status="accepted",amount_minor=250,currency="USD",
        issued_at=int(datetime.now(timezone.utc).timestamp()),result_text="Accepted for review.")
    value.update(changes);return sign_message(value,key)


@pytest.mark.asyncio
async def test_bounty_signed_receipt_binds_request_budget_and_terminal_state(monkeypatch):
    c=ctx();key=Ed25519PrivateKey.generate();_,approval=await approved_task(c,key);db=DB(c)
    @asynccontextmanager
    async def scoped(pool,tenant):yield db
    monkeypatch.setattr(state,"scoped",scoped);monkeypatch.setattr(bounty,"scoped",scoped)
    async def reply(policy,body):return receipt_envelope(key,next(iter(db.bounties.values())))
    monkeypatch.setattr(bounty,"send_once",reply)
    pending=await bounty.perform(c,"bounty.dispatch",{"approval_id":approval["record_id"]})
    assert pending["state"]=="pending_receipt_commit"
    result=await state.commit(c,db,c.pending_effects[-1],pending)
    assert result["state"]=="accepted"
    row=next(iter(db.bounties.values()))
    for changes in ({"request_sha256":"0"*64},{"amount_minor":251},{"currency":"EUR"},{"dispatch_id":str(uuid4())}):
        with pytest.raises(ValueError):bounty.validate_receipt(receipt_envelope(key,row,**changes),row)
    envelope=receipt_envelope(key,row,status="completed",sequence=2)
    rid=c.store.put("bounty.receipt",{})
    completed=await state.commit(c,db,("assurance_bounty_receipt",row["id"],envelope,rid),{})
    assert completed["state"]=="completed"
    with pytest.raises(ValueError,match="terminal"):
        await state.commit(c,db,("assurance_bounty_receipt",row["id"],receipt_envelope(key,row,sequence=3),rid),{})


@pytest.mark.parametrize("change",[{"origin":"https://127.0.0.1"},{"origin":"https://tasks.example.com/path"},
    {"path":"/a/../send"},{"idempotency_supported":False},{"secret_ref":"OPENAI_API_KEY"}])
def test_bounty_provider_cannot_supply_unbound_authority(change):
    c=ctx();key=Ed25519PrivateKey.generate();values=bounty_policy(c,key).model_dump();values.update(change)
    with pytest.raises(ValueError):bounty.BountyPolicy(**values)


class Connection:
    instances=[]
    body=b'{"test":"signed-receipt-fixture"}'
    status=200
    def __init__(self,host,family,address,timeout):
        self.host,self.address=host,address;self.requests=[];self.sock=SimpleNamespace(settimeout=lambda x:None);self.closed=False
        self.__class__.instances.append(self)
    def connect(self):pass
    def request(self,method,path,body=None,headers=None):self.requests.append((method,path,body,headers))
    def getresponse(self):
        headers=Message();headers["Content-Type"]="application/json";headers["Content-Length"]=str(len(self.body))
        stream=io.BytesIO(self.body)
        return SimpleNamespace(status=self.status,getheaders=lambda:list(headers.items()),getheader=lambda k,d=None:headers.get(k,d),read1=stream.read1)
    def close(self):self.closed=True
    def abort(self):self.closed=True


def test_bounty_transport_pins_ip_credential_and_idempotency_without_redirects(monkeypatch):
    c=ctx();key=Ed25519PrivateKey.generate();policy=bounty_policy(c,key).model_copy(update={"secret_ref":"SKYLEE_BOUNTY_SECRET_TEST"})
    monkeypatch.setenv("SKYLEE_BOUNTY_SECRET_TEST","test-ephemeral-credential")
    monkeypatch.setattr(bounty,"PinnedHTTPSConnection",Connection);Connection.instances=[]
    monkeypatch.setattr(bounty.socket,"getaddrinfo",lambda *a,**k:[(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",443))])
    body={"request":{"dispatch_id":str(uuid4())},"request_sha256":"a"*64}
    result=bounty._post(policy,body,threading.Event(),{})
    wire=Connection.instances[0]
    assert wire.address=="8.8.8.8" and wire.host=="tasks.example.com"
    assert wire.requests[0][0]=="POST" and wire.requests[0][3]["Idempotency-Key"]==body["request"]["dispatch_id"]
    assert wire.requests[0][3]["Authorization"]=="Bearer test-ephemeral-credential"
    assert "test-ephemeral-credential" not in json.dumps(result)
    monkeypatch.setattr(Connection,"status",302)
    with pytest.raises(ValueError,match="unknown"):bounty._post(policy,body,threading.Event(),{})
    assert len(Connection.instances)==2


def test_bounty_private_dns_fails_before_connection(monkeypatch):
    c=ctx();policy=bounty_policy(c,Ed25519PrivateKey.generate())
    monkeypatch.setattr(bounty,"PinnedHTTPSConnection",lambda *a,**k:pytest.fail("Private endpoint contacted"))
    monkeypatch.setattr(bounty.socket,"getaddrinfo",lambda *a,**k:[(socket.AF_INET,socket.SOCK_STREAM,6,"",("127.0.0.1",443))])
    with pytest.raises(ValueError,match="unknown"):
        bounty._post(policy,{"request":{"dispatch_id":str(uuid4())}},threading.Event(),{})


def test_bounty_expiry_during_handshake_prevents_http_disclosure(monkeypatch):
    c=ctx();policy=bounty_policy(c,Ed25519PrivateKey.generate())
    ticks={"now":100.}
    monkeypatch.setattr(bounty.time,"monotonic",lambda:ticks["now"])
    monkeypatch.setattr(bounty,"PinnedHTTPSConnection",Connection);Connection.instances=[]
    monkeypatch.setattr(Connection,"connect",lambda self:ticks.update(now=100.+policy.timeout_seconds+1))
    monkeypatch.setattr(bounty.socket,"getaddrinfo",lambda *a,**k:[(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",443))])
    with pytest.raises(ValueError,match="unknown"):
        bounty._post(policy,{"request":{"dispatch_id":str(uuid4())}},threading.Event(),{})
    assert Connection.instances[0].requests==[] and Connection.instances[0].closed


def test_bounty_rejects_escaped_credential_reflection_in_decoded_json(monkeypatch):
    c=ctx();policy=bounty_policy(c,Ed25519PrivateKey.generate()).model_copy(update={"secret_ref":"SKYLEE_BOUNTY_SECRET_TEST"})
    secret='credential-with-"-quote'
    monkeypatch.setenv("SKYLEE_BOUNTY_SECRET_TEST",secret)
    monkeypatch.setattr(bounty,"PinnedHTTPSConnection",Connection)
    monkeypatch.setattr(Connection,"body",json.dumps({"result":secret}).encode())
    monkeypatch.setattr(bounty.socket,"getaddrinfo",lambda *a,**k:[(socket.AF_INET,socket.SOCK_STREAM,6,"",("8.8.8.8",443))])
    with pytest.raises(ValueError,match="unknown"):
        bounty._post(policy,{"request":{"dispatch_id":str(uuid4())}},threading.Event(),{})


@pytest.mark.asyncio
async def test_private_record_admission_rejects_large_descriptor_before_get(monkeypatch):
    c=ctx();rid=c.store.put("privacy.shard_mapping",{"mapping":[]})
    original=c.store.describe
    async def describe(*a,**k):
        result=await original(*a,**k);result["metadata"]["encrypted_bytes"]=10000000;return result
    monkeypatch.setattr(c.store,"describe",describe)
    with pytest.raises(ValueError):await state.read_private(c,rid,"privacy.shard_mapping")
    assert all(event!="get" for event,_ in c.store.events)
