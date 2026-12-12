"""Bounded institutional controls. All outputs are advisory except gates inside the composed workflow.
No caller-supplied policy, observation, or public key grants production authority.
"""
from __future__ import annotations
from collections import defaultdict
from fractions import Fraction
from math import ceil
from typing import Literal
from pydantic import Field, StrictInt, StrictBool, model_validator
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .axiom_hardening import Input, ClaimModel, claims, wilson
from . import axiom_genome as g, axiom_frontier as f, axiom_institution as i
import json

SHA=r'^[0-9a-f]{64}$'
class Omega(Input):
    claims:ClaimModel
    lineage:f.Contamination
    architecture:g.Architecture

def omega(m, bindings):
    c=claims(m.claims,bindings); l=f.contamination(m.lineage); a=g.architecture(m.architecture)
    gates={'claims_supported':all(x['status']=='supported' for x in c['claims']), 'lineage_clean':l['passed'],'budget_feasible':a['feasible']}
    return {'gates':gates,'passed':all(gates.values()),'claims':c,'lineage':l,'architecture':a,'production_authority':False,'scope':'Non-overridable gates for this declared computation only; no external action or global policy change.'}

class MemoryRevision(Input):
    key:g.Key
    version:StrictInt=Field(ge=1,le=1000000)
    parent_digest:str|None=Field(default=None,pattern=SHA)
    observed_at:StrictInt=Field(ge=0,le=4102444800)
    statement:str=Field(min_length=1,max_length=2000)
    evidence_index:StrictInt=Field(ge=0,le=15)
    status:Literal['observation','correction','withdrawal']

class Mnemosyne(Input):
    revisions:list[MemoryRevision]=Field(min_length=1,max_length=64)
    known_at:StrictInt=Field(ge=0,le=4102444800)

def mnemosyne(m,bindings):
    rows=[]; latest={}; cutoff={}
    for r in m.revisions:
        if r.evidence_index>=len(bindings):raise ValueError('Unknown memory source')
        b=bindings[r.evidence_index]
        if not r.statement.strip() or r.statement not in b['text']:raise ValueError('Memory revision must have exact evidence')
        prev=latest.get(r.key)
        if prev is None:
            if r.version!=1 or r.parent_digest is not None or r.status!='observation':raise ValueError('Invalid initial revision')
        elif r.version!=prev['version']+1 or r.parent_digest!=prev['digest'] or r.observed_at<=prev['observed_at'] or prev['status']=='withdrawal':raise ValueError('Invalid revision chain')
        row={**r.model_dump(mode='json'),'citation':b['citation'],'source_commitment':g.digest(b)};row['digest']=g.digest(row)
        latest[r.key]=row;rows.append(row)
        if r.observed_at<=m.known_at:cutoff[r.key]=row
    active=[cutoff[k] for k in sorted(cutoff) if latest[k]['status']!='withdrawal' and cutoff[k]['status']!='withdrawal']
    return {'history':rows,'active':active,'withdrawn_keys':sorted(k for k,r in latest.items() if r['status']=='withdrawal'),'history_digest':g.digest(rows),'scope':'Exact source-bound revision chain; current withdrawals override historical views. No live vault mutation.'}

class Observation(Input):
    group:g.Key
    category:g.Key
    correct:StrictBool
    critical:StrictBool=False
    latency_ms:StrictInt=Field(ge=0,le=3600000)
    cost_units:StrictInt=Field(ge=0,le=1000000000)
    probability_bps:StrictInt=Field(ge=0,le=10000)
    abstained:StrictBool=False
class Helios(Input):
    fingerprint:str=Field(pattern=SHA)
    observations:list[Observation]=Field(min_length=1,max_length=256)

def helios(m):
    if len({x.group for x in m.observations})!=len(m.observations):raise ValueError('Repeated observation group')
    def metrics(rows):
        n=len(rows); answered=[x for x in rows if not x.abstained]; k=sum(x.correct for x in rows); times=sorted(x.latency_ms for x in rows)
        return {'n':n,'accuracy':k/n,'wilson_lower':wilson(k,n),'coverage':len(answered)/n,'answered_accuracy':sum(x.correct for x in answered)/len(answered) if answered else None,'critical_errors':sum(x.critical and not x.correct for x in rows),'brier':str(sum((Fraction(x.probability_bps,10000)-int(x.correct))**2 for x in rows)/n),'p95_ms':times[ceil(.95*n)-1],'cost_units':sum(x.cost_units for x in rows),'correct_per_cost':str(Fraction(k,sum(x.cost_units for x in rows))) if sum(x.cost_units for x in rows) else None}
    return {'fingerprint':m.fingerprint,'overall':metrics(m.observations),'slices':{k:metrics([x for x in m.observations if x.category==k]) for k in sorted({x.category for x in m.observations})},'scope':'Declared independently grouped outcomes. Correctness of abstention must be established by the scoring rubric.'}

class Morpheus(Input):
    constitution:Omega
    temporal:g.TemporalQuery
    decision:g.ResourceDecision
    architecture:g.Architecture
    knowledge:g.KnowledgeCompiler|None=None
    verification:i.Veritas|None=None
    reliability:f.Circuit|None=None
    science:i.Archimedes|None=None
    performance:Helios|None=None
    forecast:g.ForecastSet|None=None

def morpheus(m,bindings):
    # Fixed registered stage vocabulary; adaptive subset selection, not arbitrary code.
    required={'constitution','temporal'}
    optional={'knowledge','verification','reliability','science','performance','forecast'}
    known=required|optional|{'decision'}
    stages={s.key:s for s in m.architecture.stages}
    if set(stages)-known or not required<=set(m.architecture.required) or not required<=set(stages):raise ValueError('Mandatory verification stages required')
    if stages['constitution'].parents or set(stages['temporal'].parents)!={'constitution'}:raise ValueError('Unsafe stage dependencies')
    for key in optional:
        if (getattr(m,key) is not None)!=(key in stages):raise ValueError('Optional stage declaration and input must match')
        if key in stages and (not required<=set(stages[key].parents) or 'decision' in stages[key].parents):raise ValueError('Unsafe optional stage dependencies')
    if 'decision' in stages and not required<=set(stages['decision'].parents):raise ValueError('Unsafe decision dependencies')
    plan=g.architecture(m.architecture); results={}; state='abstain_or_investigate'
    # The decision always runs last, even if an optional verification node is not
    # a declared dependency. A selected verification gate cannot be bypassed.
    execution=[s for s in plan['selected'] if s!='decision']+(['decision'] if 'decision' in plan['selected'] else [])
    if plan['feasible']:
        for stage in execution:
            passed=True
            if stage=='constitution':
                results[stage]=omega(m.constitution,bindings); passed=results[stage]['passed']
            elif stage=='temporal':
                results[stage]=g.temporal(m.temporal); passed=all(r['state']=='consistent' for r in results[stage]['facts'])
            elif stage=='knowledge':
                results[stage]=g.compile_knowledge(m.knowledge,bindings); passed=all(r['status']=='observed' for r in results[stage]['assertions'])
            elif stage=='verification':
                results[stage]=i.veritas(m.verification,bindings); passed=all(r['state']=='supported_under_encoding' for r in results[stage]['claims'])
            elif stage=='reliability':
                results[stage]=f.circuit(m.reliability); passed=results[stage]['state']=='eligible_for_review'
            elif stage=='science':
                results[stage]=i.archimedes(m.science); passed=results[stage]['state']=='not_falsified'
            elif stage=='performance':
                results[stage]=helios(m.performance); passed=results[stage]['overall']['critical_errors']==0
            elif stage=='forecast':results[stage]=g.oracle(m.forecast)
            elif stage=='decision':results[stage]=g.metis(m.decision)
            if not passed:break
        else:state='completed_for_review'
    return {'state':state,'plan':plan,'executed':list(results),'results':results,'digests':{k:g.digest(v) for k,v in results.items()},'production_authority':False,'scope':'Adaptive subset of nine registered computational stages; declared costs and benefits, separate inner architecture budget, no arbitrary or live model DAG.'}

class Incident(Input):
    group:g.Key
    observed_at:StrictInt=Field(ge=0,le=4102444800)
    outcome_at:StrictInt=Field(ge=0,le=4102444800)
    precursor:StrictBool
    failure:StrictBool
    @model_validator(mode='after')
    def order(self):
        if self.outcome_at<=self.observed_at:raise ValueError('Outcome must follow precursor')
        return self
class Cassandra(Input):
    development:list[Incident]=Field(min_length=1,max_length=256)
    holdout:list[Incident]=Field(min_length=1,max_length=256)

def cassandra(m):
    all_rows=m.development+m.holdout
    if len({r.group for r in all_rows})!=len(all_rows) or max(x.outcome_at for x in m.development)>=min(x.observed_at for x in m.holdout):raise ValueError('Overlapping groups or temporal leakage')
    def stats(rows):
        tp=sum(r.precursor and r.failure for r in rows);fp=sum(r.precursor and not r.failure for r in rows);fn=sum(not r.precursor and r.failure for r in rows);tn=len(rows)-tp-fp-fn
        return {'tp':tp,'fp':fp,'fn':fn,'tn':tn,'precision':tp/(tp+fp) if tp+fp else None,'recall':tp/(tp+fn) if tp+fn else None,'precision_lower':wilson(tp,tp+fp) if tp+fp else None,'base_rate':(tp+fn)/len(rows)}
    dev=stats(m.development);hold=stats(m.holdout)
    return {'development':dev,'holdout':hold,'advisory_eligible':len(m.holdout)>=30 and hold['precision_lower'] is not None and hold['precision_lower']>hold['base_rate'] and hold['recall'] is not None and hold['recall']>=.5,'scope':'Chronological evaluation of a declared precursor; not causality, real-time monitoring or calibrated future risk.'}

class Genesis(Input):
    experiment:i.Archimedes
    development_commitment:str=Field(pattern=SHA)
    hypothesis:g.Key

def genesis(m):
    commitment=g.digest({'hypothesis':m.hypothesis,'development':[p.model_dump(mode='json') for p in m.experiment.development],'max_degree':m.experiment.max_degree,'tolerance':m.experiment.tolerance})
    if commitment!=m.development_commitment:raise ValueError('Development protocol commitment mismatch')
    result=i.archimedes(m.experiment)
    return {'protocol_commitment':commitment,'hypothesis':m.hypothesis,'result':result,'next_state':'independent_replication_review' if result['state']=='not_falsified' else 'rejected_or_refine','trusted_preregistration':False,'production_authority':False,'scope':'Committed finite polynomial search and held-out falsification; caller commitment is not a trusted timestamp.'}

class Antibody(Input):
    rule_key:g.Key
    revision:StrictInt=Field(ge=1,le=1000000)
    prior_failure:ClaimModel
    candidate:ClaimModel

def antibody(m,bindings):
    prior=claims(m.prior_failure,bindings); candidate=claims(m.candidate,bindings)
    if any(x['status']!='contradicted' for x in prior['claims']):raise ValueError('Antibody requires demonstrated canonical contradiction')
    keys={(c.fact_key,c.unit) for c in m.prior_failure.claims}
    if {(c.fact_key,c.unit) for c in m.candidate.claims}!=keys:raise ValueError('Candidate must cover identical rule scope')
    return {'rule_commitment':g.digest({'rule':m.rule_key,'revision':m.revision,'failure':m.prior_failure.model_dump(mode='json'),'source_commitments':[g.digest(b) for b in bindings]}),'prior':prior,'candidate':candidate,'passed':all(x['status']=='supported' for x in candidate['claims']),'partition':'development_only','production_authority':False,'scope':'Source-scoped numeric regression; no automatic global immunity or rule deployment.'}

class Argus(Input):
    experiment:f.Mutation
    corpus_sha256:str=Field(pattern=SHA)
    baseline_predictions_sha256:str=Field(pattern=SHA)
    candidate_predictions_sha256:str=Field(pattern=SHA)
    reviewer:g.Key
    author:g.Key
    reviewer_public_key:str=Field(pattern=SHA)
    signature:str=Field(pattern=r'^[0-9a-f]{128}$')
    verdict:Literal['accept_for_review','reject']

def argus_statement(m):
    report=f.mutation(m.experiment)
    if any(p.category!='ordinary' and not p.candidate for p in m.experiment.heldout.pairs):
        report['qualified_for_review']=False
        report['reasons']=sorted(set(report['reasons']+['critical_category_failure']))
    return {'format':'skylee-argus-v1','reviewer':m.reviewer,'author':m.author,'reviewer_public_key':m.reviewer_public_key,'verdict':m.verdict,'corpus_sha256':m.corpus_sha256,'baseline_predictions_sha256':m.baseline_predictions_sha256,'candidate_predictions_sha256':m.candidate_predictions_sha256,'experiment_digest':g.digest(m.experiment.model_dump(mode='json')),'report_digest':g.digest(report),'production_authority':False},report

def argus(m):
    if m.reviewer==m.author:raise ValueError('Distinct reviewer required')
    statement,report=argus_statement(m)
    try:Ed25519PublicKey.from_public_bytes(bytes.fromhex(m.reviewer_public_key)).verify(bytes.fromhex(m.signature),json.dumps(statement,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode())
    except (InvalidSignature,ValueError) as exc:raise ValueError('Invalid audit signature') from exc
    return {'statement':statement,'report':report,'signature_valid':True,'eligible_for_review':m.verdict=='accept_for_review' and report['qualified_for_review'],'independently_enrolled_key':False,'production_authority':False,'scope':'Signature verified against caller-supplied key; independent key enrollment and custody required for trust.'}

MODELS={'axiom.omega':Omega,'axiom.mnemosyne':Mnemosyne,'axiom.helios':Helios,'axiom.morpheus':Morpheus,'axiom.cassandra':Cassandra,'axiom.genesis':Genesis,'axiom.antibody':Antibody,'axiom.argus':Argus}
BOUND_FUNCTIONS={'axiom.omega':omega,'axiom.mnemosyne':mnemosyne,'axiom.morpheus':morpheus,'axiom.antibody':antibody}
FUNCTIONS={'axiom.helios':helios,'axiom.cassandra':cassandra,'axiom.genesis':genesis,'axiom.argus':argus}
