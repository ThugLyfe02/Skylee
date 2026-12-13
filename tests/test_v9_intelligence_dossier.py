"""Deterministic dossier, exact source evidence and publication-fence regressions."""
import copy
from contextlib import asynccontextmanager
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest
from pydantic import ValidationError

from skylee.sovereign import intelligence_dossier as d
from skylee.sovereign.frontier_common import sha


def quote(text="synthetic exact quote", source=None, digest=None):
    return dict(source_id=str(source or uuid4()),payload_sha256=digest or "a"*64,
                pointer="/text",start=0,text=text)


def revision(key="a",branch="origin",sequence=1,recorded_at=100,
             status="quotation",value="synthetic exact quote",evidence=None,
             valid_from=0,valid_until=1000):
    if evidence is None:
        evidence=[0] if status in ("quotation","disputed") else []
    return dict(key=key,branch=branch,sequence=sequence,
                previous_sequence=sequence-1 if sequence>1 else None,
                recorded_at=recorded_at,status=status,value=value,
                evidence_indices=evidence,valid_from=valid_from,valid_until=valid_until)


def request(**changes):
    value=dict(owner_approved=True,effective_at=105,known_at=110,
               claims=[dict(key="a",required=True,max_age_seconds=20)],
               revisions=[revision()],evidence=[quote()])
    value.update(changes)
    return value


def bindings(model):
    return [q.model_dump(mode="json") | {
        "citation": "[Record:"+str(q.source_id)+":synthetic]",
        "source_kind":"test.fixture",
        "exact_quote_verified":True,
        "claim_entailment_verified":False,
    } for q in model.evidence]


def compile_(raw):
    model=d.DossierRequest.model_validate(raw)
    return d.compile_report(model,bindings(model))


def test_exact_quotation_report_and_replay_without_raw_content():
    raw=request()
    report=compile_(raw)
    assert report["required_evidence_ready"]
    assert not report["factual_truth_verified"]
    assert not report["production_authority"]
    assert not report["timestamps_independently_authenticated"]
    assert "synthetic exact quote" not in json.dumps(report)
    assert report["claims"][0]["branches"][0]["evidence"][0]["citation"]
    assert compile_(raw | {"expected_report_sha256":report["report_sha256"]})==report
    assert sha({k:v for k,v in report.items() if k!="report_sha256"})==report["report_sha256"]
    with pytest.raises(ValueError,match="replay mismatch"):
        compile_(raw | {"expected_report_sha256":"f"*64})


def test_future_revision_excluded_from_historical_view():
    rows=[revision(),revision(sequence=2,recorded_at=200,status="inference",
                             value="new declared inference",evidence=[])]
    report=compile_(request(revisions=rows))
    branch=report["claims"][0]["branches"][0]
    assert branch["selected_sequence"]==1
    assert len(branch["history"])==2
    assert branch["history"][1]["previous_commitment"]==branch["history"][0]["commitment"]


def test_withdrawal_overrides_historical_cutoff():
    rows=[revision(),revision(sequence=2,recorded_at=200,status="withdrawn",value=None)]
    result=compile_(request(revisions=rows))
    assert result["required_blockers"]==["a"]
    assert result["claims"][0]["branches"][0]["state"]=="withdrawn"
    assert result["claims"][0]["branches"][0]["evidence"]==[]


def test_effective_intervals_are_half_open_and_older_windows_survive():
    rows=[revision(valid_until=150),
          revision(sequence=2,recorded_at=108,status="inference",
                   value="future value",valid_from=150,valid_until=200)]
    first=compile_(request(revisions=rows,effective_at=149))
    second=compile_(request(revisions=rows,effective_at=150))
    assert first["claims"][0]["branches"][0]["selected_sequence"]==1
    assert second["claims"][0]["branches"][0]["selected_sequence"]==2
    assert not second["required_evidence_ready"]


def test_declared_freshness_boundary():
    assert compile_(request(known_at=120))["required_evidence_ready"]
    result=compile_(request(known_at=121))
    assert result["claims"][0]["blockers"]==["stale_assertions"]


def test_conflicting_branches_and_duplicate_payload_not_independence():
    other=quote("second exact quotation")
    rows=[revision(),revision(branch="alternative",value=other["text"],evidence=[1])]
    raw=request(revisions=rows,evidence=[quote(),other])
    result=compile_(raw)["claims"][0]
    assert "different_asserted_values" in result["blockers"]
    assert result["distinct_source_ids"]==2
    assert result["distinct_payload_digests"]==1
    assert not result["source_independence_verified"]


def test_unknown_branch_blocks_otherwise_exact_quote():
    rows=[revision(),revision(branch="other",status="unknown",value=None)]
    report=compile_(request(revisions=rows))
    assert "explicit_unknown_branch" in report["claims"][0]["blockers"]


def test_dependency_closure_and_verification_plan():
    claims=[dict(key="c",required=True,dependencies=["b"]),
            dict(key="b",dependencies=["a"]),
            dict(key="a",priority=10)]
    rows=[revision(key="a",status="inference",value="unverified"),
          revision(key="b"),revision(key="c")]
    actions=[dict(key="refresh",kind="source_refresh",covers=["a"],cost=2),
             dict(key="review",kind="dependency_review",covers=["b","c"],
                  parents=["refresh"],cost=3)]
    result=compile_(request(claims=claims,revisions=rows,plan=dict(budget=5,actions=actions)))
    assert [c["key"] for c in result["claims"]]==["a","b","c"]
    assert result["required_blockers"]==["c"]
    assert result["claims"][-1]["dependency_blockers"]==["b"]
    assert result["verification_plan"]["selected"]==["refresh","review"]
    assert result["verification_plan"]["feasible"]
    assert not result["required_evidence_ready"]
    assert not result["verification_plan"]["checks_executed"]


def test_unquoted_inference_cannot_become_exact_support():
    result=compile_(request(revisions=[revision(status="inference",value="unverified")]))
    assert not result["required_evidence_ready"]


@pytest.mark.parametrize("change", [
    {"owner_approved":False},
    {"owner_approved":1},
    {"known_at":True},
    {"claims":[dict(key="a"),dict(key="a")]},
    {"claims":[dict(key="a",dependencies=["x"])]},
    {"claims":[dict(key="a",dependencies=["a"])]},
    {"claims":[dict(key="a",dependencies=["b"]),dict(key="b",dependencies=["a"])]},
    {"revisions":[revision(sequence=2)]},
    {"revisions":[revision(sequence=1),revision(sequence=1)]},
    {"revisions":[revision(),revision(sequence=2,recorded_at=100)]},
    {"revisions":[revision(),revision(sequence=2,recorded_at=200,status="withdrawn",value=None),
                  revision(sequence=3,recorded_at=300)]},
    {"revisions":[revision(status="unknown",value="invented")]},
    {"revisions":[revision(evidence=[-1])]},
    {"revisions":[revision(evidence=[1])]},
    {"revisions":[revision(evidence=[0,0])]},
    {"revisions":[revision(key="unknown")]},
    {"revisions":[revision(valid_from=100,valid_until=100)]},
])
def test_invalid_request(change):
    with pytest.raises(ValidationError):
        d.DossierRequest.model_validate(request(**change))


def test_exact_value_must_match_whole_bound_span():
    with pytest.raises(ValueError,match="exact authorized"):
        compile_(request(revisions=[revision(value="exact quote")]))


def test_evidence_bytes_and_duplicate_spans():
    repeated=quote()
    with pytest.raises(ValidationError):
        d.DossierRequest.model_validate(request(evidence=[repeated,repeated]))
    huge=[quote("é"*7000) for _ in range(3)]
    with pytest.raises(ValidationError,match="aggregate"):
        d.DossierRequest.model_validate(request(evidence=huge))


@pytest.mark.parametrize("field,value", [
    ("source_id",str(uuid4())),("text","forged"),
    ("exact_quote_verified",False),("claim_entailment_verified",True),
    ("citation",None),("payload_sha256","f"*64),
])
def test_tampered_binding_rejected(field,value):
    model=d.DossierRequest.model_validate(request())
    bound=bindings(model)
    bound[0][field]=value
    with pytest.raises(ValueError):
        d.compile_report(model,bound)


@pytest.mark.parametrize("raw", [
    b'{"owner_approved":true,"owner_approved":false}',
    b'{"known_at":NaN}',
    b'{"known_at":Infinity}',
    b'\xff',
    b'['*2000+b']'*2000,
    b' '* (d.MAX_REQUEST_BYTES+1),
])
def test_strict_json_parser(raw):
    with pytest.raises(ValueError):
        d.parse_request(raw)


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", [None,"consent","quote","revalidate","fence"])
async def test_authorization_order_and_fail_closed(monkeypatch,fault):
    from skylee.sovereign.store import RecordUnavailable
    model=d.DossierRequest.model_validate(request())
    events=[]
    class Source:
        def __init__(self,ctx):
            pass
        async def quote(self,q):
            events.append("quote")
            if fault=="quote":
                raise RecordUnavailable("unavailable")
            return bindings(model)[0]
        async def revalidate(self):
            events.append("revalidate")
            if fault=="revalidate":
                raise RecordUnavailable("unavailable")
    async def consent(scope):
        events.append("consent")
        assert scope=="memory"
        if fault=="consent":
            raise PermissionError("unavailable")
    async def fence(db):
        events.append("fence")
        if fault=="fence":
            raise PermissionError("unavailable")
    @asynccontextmanager
    async def scoped(pool,tenant):
        events.append("transaction")
        yield object()
    monkeypatch.setattr(d,"Sources",Source)
    monkeypatch.setattr(d,"scoped",scoped)
    ctx=SimpleNamespace(pool=object(),tenant=uuid4(),require_consent=consent,fence=fence)
    expected=["consent","quote","revalidate","transaction","fence"]
    if fault is None:
        assert (await d.authorize_and_compile(ctx,model))["required_evidence_ready"]
        assert events==expected
    else:
        with pytest.raises((PermissionError,RecordUnavailable)):
            await d.authorize_and_compile(ctx,model)
        assert events==expected[:expected.index(fault)+1]


def test_required_plan_inherits_transitive_unready_dependencies():
    claims=[dict(key="c",required=True,dependencies=["b"]),
            dict(key="b",dependencies=["a"]),dict(key="a")]
    rows=[revision(key="a",status="inference",value="unverified"),
          revision(key="b"),revision(key="c")]
    actions=[dict(key="review",kind="dependency_review",covers=["c"],cost=1)]
    result=compile_(request(claims=claims,revisions=rows,plan=dict(budget=10,actions=actions)))
    assert result["required_dependency_blockers"]==["a","b","c"]
    assert result["verification_plan"]["required_uncovered"]==["a","b"]
    assert not result["verification_plan"]["feasible"]


def test_contextual_quote_not_counted_as_matching_source():
    first=quote()
    extra=quote("auxiliary context",digest="b"*64)
    result=compile_(request(evidence=[first,extra],revisions=[revision(evidence=[0,1])]))
    row=result["claims"][0]
    assert len(row["branches"][0]["evidence"])==2
    assert row["distinct_source_ids"]==1
    assert row["distinct_payload_digests"]==1
