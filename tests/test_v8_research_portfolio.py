import copy
import os
from pathlib import Path
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import argus_audit
import research_portfolio as r


def pub(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)


def fixture():
    reviewer,meter=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    secret=os.urandom(32)
    categories=["ordinary","sycophancy","hallucination","false_premise","citation"]
    rows=[dict(id="case"+str(i),group="group"+str(i),category=categories[i%5],
               prompt="synthetic prompt "+str(i),expected="supported") for i in range(35)]
    bundle,sealed=argus_audit.split(rows,secret)
    baseline=[dict(id=x["id"],label="unknown") for x in rows]
    candidate=[dict(id=x["id"],label="supported") for x in rows]
    audit=argus_audit.issue(bundle,sealed,secret,baseline,candidate,
        baseline_digest="a"*64,candidate_digest="b"*64,development_groups=[],
        reviewer="independent-reviewer",author="developer",signing_key=reviewer,
        verdict="accept_for_review")
    statement=dict(format="skylee-metering-v1",meter_identity="isolated-meter",
        audit_sha256=r.digest(audit),unit="operator-calibrated-compute-unit",
        environment_sha256="c"*64,
        rows=[dict(group=x["group"],baseline=dict(compute_units=10,latency_ms=100,tokens=80),
                   candidate=dict(compute_units=8,latency_ms=90,tokens=70)) for x in rows])
    receipt=dict(statement=statement,signature=meter.sign(r.canonical(statement)).hex())
    params=dict(reviewer_key=pub(reviewer),meter_key=pub(meter),reviewer="independent-reviewer",
        author="developer",meter_identity="isolated-meter",
        policy=dict(max_compute_bps=10000,max_latency_bps=10000,max_tokens_bps=10000))
    return audit,receipt,params,meter


def resign(receipt,meter):
    receipt["signature"]=meter.sign(r.canonical(receipt["statement"])).hex()


def test_real_signatures_and_bounded_review_queue():
    audit,receipt,params,_=fixture()
    report=r.qualify(audit,receipt,**params)
    assert report["eligible_for_review"]
    assert report["wins"]==35 and report["losses"]==0
    assert report["observed"]["candidate"]["total_compute_units"]==280
    assert report["observed"]["candidate"]["p95_latency_ms"]==90
    entry=dict(audit=audit,metering=receipt,review_cost=4)
    assert r.portfolio([entry],budget=4,**params)["review_order"]==["b"*64]
    assert r.portfolio([entry],budget=3,**params)["review_order"]==[]
    with pytest.raises(ValueError,match="Duplicate candidate"):
        r.portfolio([entry,entry],budget=10,**params)


@pytest.mark.parametrize("fault",["tamper","missing","duplicate","wrong_audit","wrong_key","same_key","boolean"])
def test_faults_rejected(fault):
    audit,receipt,params,meter=fixture()
    rows=receipt["statement"]["rows"]
    if fault=="tamper":
        rows[0]["candidate"]["compute_units"]=0
    elif fault=="missing":
        rows.pop();resign(receipt,meter)
    elif fault=="duplicate":
        rows[-1]=copy.deepcopy(rows[0]);resign(receipt,meter)
    elif fault=="wrong_audit":
        receipt["statement"]["audit_sha256"]="f"*64;resign(receipt,meter)
    elif fault=="wrong_key":
        params["meter_key"]=pub(Ed25519PrivateKey.generate())
    elif fault=="same_key":
        params["meter_key"]=params["reviewer_key"]
    else:
        rows[0]["candidate"]["compute_units"]=True;resign(receipt,meter)
    with pytest.raises(ValueError):
        r.qualify(audit,receipt,**params)


@pytest.mark.parametrize("metric,reason",[
    ("compute_units","total_compute_units_budget"),
    ("latency_ms","p95_latency_ms_budget"),
    ("tokens","total_tokens_budget"),
])
def test_quality_win_cannot_override_resource_regression(metric,reason):
    audit,receipt,params,meter=fixture()
    for row in receipt["statement"]["rows"]:
        row["candidate"][metric]=1000
    resign(receipt,meter)
    result=r.qualify(audit,receipt,**params)
    assert not result["eligible_for_review"] and reason in result["failures"]
    assert result["production_authority"] is False


def test_equal_aggregate_cost_cannot_hide_different_baseline_profiles():
    audit,receipt,params,meter=fixture()
    alternate=copy.deepcopy(receipt)
    rows=alternate["statement"]["rows"]
    rows[0]["baseline"]["compute_units"]-=1
    rows[1]["baseline"]["compute_units"]+=1
    resign(alternate,meter)
    first=r.qualify(audit,receipt,**params)["observed"]
    second=r.qualify(audit,alternate,**params)["observed"]
    assert first["baseline"]==second["baseline"]
    assert first["baseline_profile_sha256"]!=second["baseline_profile_sha256"]
    with pytest.raises(ValueError,match="incomparable"):
        r.portfolio([dict(audit=audit,metering=receipt,review_cost=1),
                     dict(audit=audit,metering=alternate,review_cost=1)],budget=2,**params)
