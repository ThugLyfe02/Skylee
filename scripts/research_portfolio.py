"""PARALLAX / EUREKA / LOGOS: offline qualification of research investments.

The independent Argus scorer supplies correctness evidence. A separate pinned
metering signer attests matched resource observations. Neither signature proves
that a model ran or that measurements were truthful; key custody and an isolated
measurement environment are operator prerequisites. No activation authority.
"""
from __future__ import annotations

import argparse
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from argus_audit import verify as verify_argus

MAX_BYTES = 2_000_000
MAX_GROUPS = 256
MAX_CANDIDATES = 32
METRICS = ("compute_units", "latency_ms", "tokens")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def digest(value):
    return sha256(canonical(value)).hexdigest()


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("Invalid bounded integer")
    return value


def fields(value, expected):
    if not isinstance(value, dict) or set(value) != set(expected):
        raise ValueError("Unexpected evidence fields")


def verify_metering(receipt, pinned_key, audit, meter_identity):
    fields(receipt, ("statement", "signature"))
    statement = receipt["statement"]
    fields(statement, ("format", "meter_identity", "audit_sha256", "unit",
                       "environment_sha256", "rows"))
    if (statement["format"] != "skylee-metering-v1"
            or statement["meter_identity"] != meter_identity
            or statement["audit_sha256"] != digest(audit)
            or statement["unit"] != "operator-calibrated-compute-unit"
            or not isinstance(statement["environment_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", statement["environment_sha256"])):
        raise ValueError("Metering identity, audit or unit binding mismatch")
    try:
        signature = bytes.fromhex(receipt["signature"])
        Ed25519PublicKey.from_public_bytes(pinned_key).verify(signature,canonical(statement))
    except (TypeError, ValueError, InvalidSignature) as exc:
        raise ValueError("Invalid metering signature") from exc
    groups = {x["group"] for x in audit["experiment"]["heldout"]["pairs"]}
    rows = statement["rows"]
    if not isinstance(rows,list) or not 1 <= len(rows) <= MAX_GROUPS or len(rows)!=len(groups):
        raise ValueError("Incomplete matched metering")
    seen=set()
    totals={arm:{key:[] for key in METRICS} for arm in ("baseline","candidate")}
    for row in rows:
        fields(row,("group","baseline","candidate"))
        group=row["group"]
        if not isinstance(group,str) or group not in groups or group in seen:
            raise ValueError("Unknown or duplicated measurement group")
        seen.add(group)
        for arm in totals:
            fields(row[arm],METRICS)
            for key in METRICS:
                totals[arm][key].append(integer(row[arm][key],0,10**12))
    def p95(values):
        return sorted(values)[(95*len(values)+99)//100-1]
    return {"environment_sha256":statement["environment_sha256"],
            "groups":len(seen),
            "baseline_profile_sha256":digest(sorted(
                ({"group":row["group"],"baseline":row["baseline"]} for row in rows),
                key=lambda row:row["group"])),
            **{arm:{"total_compute_units":sum(metrics["compute_units"]),
                    "p95_latency_ms":p95(metrics["latency_ms"]),
                    "total_tokens":sum(metrics["tokens"])}
               for arm,metrics in totals.items()}}


def qualify(audit, receipt, *, reviewer_key, meter_key, reviewer, author,
            meter_identity, policy):
    """Evidence-bound advisory screen; no self-selected keys or hidden labels."""
    fields(policy,("max_compute_bps","max_latency_bps","max_tokens_bps"))
    for value in policy.values():
        integer(value,1,20000)
    if (reviewer_key==meter_key or meter_identity in (reviewer,author)
            or len(reviewer_key)!=32 or len(meter_key)!=32):
        raise ValueError("Distinct reviewer and metering custody required")
    result=verify_argus(audit,reviewer_key,reviewer,author)
    observed=verify_metering(receipt,meter_key,audit,meter_identity)
    pairs=audit["experiment"]["heldout"]["pairs"]
    wins=sum(not x["baseline"] and x["candidate"] for x in pairs)
    losses=sum(x["baseline"] and not x["candidate"] for x in pairs)
    failures=[]
    if not result["eligible_for_review"]:
        failures.append("argus_quality_gate")
    comparisons=(("total_compute_units","max_compute_bps"),
                 ("p95_latency_ms","max_latency_bps"),
                 ("total_tokens","max_tokens_bps"))
    for metric,threshold in comparisons:
        if observed["candidate"][metric]*10000 > observed["baseline"][metric]*policy[threshold]:
            failures.append(metric+"_budget")
    return {"format":"skylee-research-screen-v1",
            "candidate":audit["experiment"]["candidate_digest"],
            "baseline":audit["experiment"]["baseline_digest"],
            "corpus":audit["corpus_sha256"],
            "audit_sha256":digest(audit),"metering_sha256":digest(receipt),
            "policy_sha256":digest(policy),"wins":wins,"losses":losses,
            "observed":observed,"eligible_for_review":not failures,
            "failures":failures,"production_authority":False}


def portfolio(entries, *, budget, policy, reviewer_key, meter_key,
              reviewer, author, meter_identity):
    """Reverify every evidence bundle, then allocate a declared review budget.

    Comparisons require a common baseline, corpus and measurement environment.
    Greedy density ranking is transparent, not globally optimal; quality gains
    across candidates are not assumed to be independent or additive.
    """
    integer(budget,0,100000)
    if not isinstance(entries,list) or not 1<=len(entries)<=MAX_CANDIDATES:
        raise ValueError("Invalid portfolio size")
    reports=[]
    seen=set()
    common=None
    for entry in entries:
        fields(entry,("audit","metering","review_cost"))
        cost=integer(entry["review_cost"],1,100000)
        report=qualify(entry["audit"],entry["metering"],reviewer_key=reviewer_key,
                       meter_key=meter_key,reviewer=reviewer,author=author,
                       meter_identity=meter_identity,policy=policy)
        key=(report["baseline"],report["corpus"],report["observed"]["environment_sha256"],
             entry["audit"]["baseline_predictions_sha256"],
             digest(sorted(({"group":p["group"],"category":p["category"],
                            "baseline":p["baseline"]} for p in entry["audit"]["experiment"]["heldout"]["pairs"]),
                           key=lambda p:p["group"])),
             report["observed"]["baseline_profile_sha256"])
        if common is not None and common!=key:
            raise ValueError("Portfolio contains incomparable experiment conditions")
        common=key
        if report["candidate"] in seen:
            raise ValueError("Duplicate candidate")
        seen.add(report["candidate"])
        reports.append({**report,"review_cost":cost})
    eligible=sorted((r for r in reports if r["eligible_for_review"]),
        key=lambda r:(-Fraction(r["wins"]-r["losses"],r["review_cost"]),
                      r["observed"]["candidate"]["total_compute_units"],r["candidate"]))
    remaining=budget
    selected=[]
    for report in eligible:
        if report["review_cost"]<=remaining:
            selected.append(report["candidate"])
            remaining-=report["review_cost"]
    return {"format":"skylee-research-portfolio-v1",
            "reports":sorted(reports,key=lambda r:r["candidate"]),
            "review_order":selected,"review_budget":budget,
            "remaining_review_budget":remaining,"production_authority":False,
            "scope":"Advisory research queue; no model activation or allocation of live compute."}


def read_json(path):
    with path.open("rb") as stream:
        raw=stream.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:
        raise ValueError("Evidence input exceeds byte limit")
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key]=value
        return result
    return json.loads(raw,object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Nonfinite JSON")))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("entries","policy","reviewer-key","meter-key"):
        p.add_argument("--"+key,type=Path,required=True)
    for key in ("reviewer","author","meter-identity"):
        p.add_argument("--"+key,required=True)
    p.add_argument("--budget",type=int,required=True)
    a=p.parse_args()
    result=portfolio(read_json(a.entries),budget=a.budget,policy=read_json(a.policy),
                     reviewer_key=a.reviewer_key.read_bytes(),meter_key=a.meter_key.read_bytes(),
                     reviewer=a.reviewer,author=a.author,meter_identity=a.meter_identity)
    print(json.dumps(result,sort_keys=True,allow_nan=False))


if __name__=="__main__":
    main()
