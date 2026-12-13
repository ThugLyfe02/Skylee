"""Institutional qualification and composition. No implicit production authority."""
from __future__ import annotations
from fractions import Fraction
from collections import defaultdict
from math import sqrt, log
from typing import Literal
from pydantic import Field, StrictInt, StrictBool, model_validator
from .axiom_hardening import Input, KEY, ClaimModel, claims
from . import axiom_genome as g, axiom_frontier as f

class Singularity(Input):
    knowledge: g.KnowledgeCompiler
    claim_model: ClaimModel
    chronology: g.TemporalQuery
    decision: g.ResourceDecision
    architecture: g.Architecture
    lineage: f.Contamination

def singularity(m, bindings):
    # Fixed bounded composition: every mandatory gate executes, and optional
    # decision planning cannot conceal an adverse result.
    evidence=g.compile_knowledge(m.knowledge,bindings)
    checked=claims(m.claim_model,bindings)
    temporal=g.temporal(m.chronology)
    lineage=f.contamination(m.lineage)
    reasons=[]
    if any(x['status']!='supported' for x in checked['claims']): reasons.append('unresolved_claim')
    if any(x['state']!='consistent' for x in temporal['facts']): reasons.append('unresolved_temporal_fact')
    if not lineage['passed']: reasons.append('contaminated_lineage')
    plan=g.architecture(m.architecture)
    if not plan['feasible']: reasons.append('insufficient_budget')
    stages={'knowledge':evidence,'claims':checked,'temporal':temporal,'lineage':lineage,'architecture':plan}
    if not reasons: stages['decision']=g.metis(m.decision)
    return {'state':'abstain_or_investigate' if reasons else 'eligible_for_review','reasons':reasons,'stages':stages,'stage_digests':{k:g.digest(v) for k,v in stages.items()},'production_authority':False,'scope':'Fixed composition of six bounded declared models; optional decision stage withheld on failed gates. No live inference or automatic action.'}

class Judgment(Input):
    reviewer:str=Field(pattern=KEY)
    claim_key:str=Field(pattern=KEY)
    label:Literal['supported','contradicted','unknown']
    evidence_index:StrictInt=Field(ge=0,le=15)
    quote:str=Field(min_length=1,max_length=2000)
class Veritas(Input):
    claim_model:ClaimModel
    judgments:list[Judgment]=Field(max_length=128)
    quorum:StrictInt=Field(default=2,ge=2,le=8)

def veritas(m,bindings):
    base=claims(m.claim_model,bindings); votes=defaultdict(dict)
    keys={c.key for c in m.claim_model.claims}
    for j in m.judgments:
        if j.claim_key not in keys or j.reviewer in votes[j.claim_key] or j.evidence_index>=len(bindings) or not j.quote.strip() or j.quote not in bindings[j.evidence_index]['text']:
            raise ValueError('Invalid or duplicate reviewer evidence')
        votes[j.claim_key][j.reviewer]=j.label
    rows=[]
    for c in base['claims']:
        v=votes[c['key']]; labels=set(v.values())
        state='contested' if 'contradicted' in labels or c['status']=='contradicted' or c['source_conflict'] else 'supported_under_encoding' if len(v)>=m.quorum and labels=={'supported'} and c['status']=='supported' else 'unverified'
        rows.append({'key':c['key'],'state':state,'numeric_check':c,'declared_votes':v})
    return {'claims':rows,'reviewer_independence_verified':False,'production_authority':False,'scope':'Exact source anchors and declared judgments. Use separate signed panel for enrolled identity verification; not general semantic entailment.'}

class Ouroboros(Input):
    mutation:f.Mutation
    failure_groups:list[str]=Field(min_length=1,max_length=256)
    frozen_corpus_sha256:str=Field(pattern=r'^[0-9a-f]{64}$')

def ouroboros(m):
    if len(set(m.failure_groups))!=len(m.failure_groups) or not set(m.failure_groups)<=set(m.mutation.development_groups):raise ValueError('Failure fixtures must remain in development')
    report=f.mutation(m.mutation)
    if any(p.category!='ordinary' and not p.candidate for p in m.mutation.heldout.pairs):
        report['qualified_for_review']=False
        report['reasons']=sorted(set(report['reasons']+['critical_category_failure']))
    return {'candidate_sha256':m.mutation.candidate_digest,'baseline_sha256':m.mutation.baseline_digest,'corpus_commitment':m.frozen_corpus_sha256,'failure_groups':sorted(m.failure_groups),'qualification':report,'next_state':'independent_review' if report['qualified_for_review'] else 'rejected','release_authorized':False,'experiment_sha256':g.digest(m.model_dump(mode='json')),'scope':'Evaluates declared paired outcomes; no autonomous mutation, trusted custody, or release.'}

class Measurement(Input):
    group:str=Field(pattern=KEY)
    delta_bps:StrictInt=Field(ge=-10000,le=10000)
    cost:StrictInt=Field(ge=1,le=10000)
    critical_error:StrictBool=False
class MeasuredStage(Input):
    key:str=Field(pattern=KEY)
    parents:list[g.Key]=Field(max_length=16)
    observations:list[Measurement]=Field(min_length=1,max_length=256)
class Hyperion(Input):
    stages:list[MeasuredStage]=Field(min_length=1,max_length=16)
    mandatory:list[g.Key]=Field(min_length=1,max_length=16)
    budget:StrictInt=Field(ge=1,le=100000)

def hyperion(m):
    if len({s.key for s in m.stages})!=len(m.stages):raise ValueError('Duplicate stage')
    all_keys={s.key for s in m.stages}
    if set(m.mandatory)-all_keys or any(set(s.parents)-all_keys or len(set(s.parents))!=len(s.parents) for s in m.stages):raise ValueError('Invalid stage graph')
    rows=[]; nodes=[]; rejected=set()
    for s in m.stages:
        n=len(s.observations)
        if len({o.group for o in s.observations})!=n:raise ValueError('Duplicate measurement group')
        lower=sum(o.delta_bps for o in s.observations)/n-10000*sqrt(2*log(len(m.stages)/.05)/n)
        cost=max(o.cost for o in s.observations)
        critical=any(o.critical_error for o in s.observations)
        eligible=n>=30 and not critical and lower>0
        if not eligible:rejected.add(s.key)
        rows.append({'key':s.key,'groups':n,'lower_bps':lower,'observed_max_cost':cost,'eligible':eligible})
        nodes.append(g.Stage(key=s.key,parents=s.parents,cost=cost,benefit=max(0,int(lower))))
    # Validate full graph before dropping ineligible nodes; dependents are also barred.
    g.architecture(g.Architecture(stages=nodes,required=m.mandatory,budget=m.budget))
    while True:
        new={s.key for s in nodes if set(s.parents)&rejected}-rejected
        if not new:break
        rejected|=new
    result=None if set(m.mandatory)&rejected else g.architecture(g.Architecture(stages=[s for s in nodes if s.key not in rejected],required=m.mandatory,budget=m.budget))
    return {'measurements':rows,'excluded':sorted(rejected),'plan':result,'state':'eligible_for_review' if result and result['feasible'] else 'insufficient_qualified_capacity','scope':'Bonferroni-Hoeffding lower bounds under declared independent bounded groups; additive stage effects and future cost bounds unproven.','production_authority':False}

class Point(Input):
    x:StrictInt=Field(ge=-1000,le=1000)
    y:StrictInt=Field(ge=-1000000,le=1000000)
class Archimedes(Input):
    development:list[Point]=Field(min_length=2,max_length=16)
    holdout:list[Point]=Field(min_length=1,max_length=32)
    replication:list[Point]=Field(min_length=1,max_length=32)
    max_degree:StrictInt=Field(default=4,ge=0,le=8)
    tolerance:StrictInt=Field(default=0,ge=0,le=1000000)

def polynomial(points):
    # Exact Newton divided differences.
    xs=[p.x for p in points]; coeff=[Fraction(p.y) for p in points]
    for j in range(1,len(xs)):
        for i in range(len(xs)-1,j-1,-1):coeff[i]=(coeff[i]-coeff[i-1])/(xs[i]-xs[i-j])
    return xs,coeff

def evaluate(xs,cs,x):
    result=cs[-1]
    for i in range(len(cs)-2,-1,-1):result=cs[i]+(x-xs[i])*result
    return result

def archimedes(m):
    points=m.development+m.holdout+m.replication
    if len({p.x for p in points})!=len(points):raise ValueError('Overlapping or repeated experimental coordinates')
    dev=sorted(m.development,key=lambda p:p.x); candidate=None
    for d in range(min(m.max_degree,len(dev)-1)+1):
        xs,cs=polynomial(dev[:d+1])
        if all(abs(evaluate(xs,cs,p.x)-p.y)<=m.tolerance for p in dev):candidate=(xs,cs);break
    if candidate is None:return {'state':'no_candidate','proof_of_truth':False}
    xs,cs=candidate
    def check(rows):
        return [{'x':p.x,'observed':p.y,'predicted':str(evaluate(xs,cs,p.x)),'error':str(abs(evaluate(xs,cs,p.x)-p.y))} for p in rows if abs(evaluate(xs,cs,p.x)-p.y)>m.tolerance]
    hold=check(m.holdout);rep=check(m.replication)
    return {'degree':len(cs)-1,'newton_nodes':xs,'coefficients':[str(c) for c in cs],'holdout_counterexamples':hold,'replication_counterexamples':rep,'state':'falsified' if hold or rep else 'not_falsified','experiment_sha256':g.digest(m.model_dump(mode='json')),'proof_of_truth':False,'scope':'Polynomial candidate chosen only on development coordinates. Declared holdout and replication observations are not independently authenticated.'}

class SpecialistTrial(Input):
    fingerprint:str=Field(pattern=r'^[0-9a-f]{64}$')
    domain:str=Field(pattern=KEY)
    comparison:f.Replay
    cost:StrictInt=Field(ge=1,le=1000000)
class Pantheon(Input):
    baseline_fingerprint:str=Field(pattern=r'^[0-9a-f]{64}$')
    domain:str=Field(pattern=KEY)
    trials:list[SpecialistTrial]=Field(min_length=1,max_length=16)
    max_cost:StrictInt=Field(ge=1,le=1000000)

def pantheon(m):
    if len({(t.fingerprint,t.domain) for t in m.trials})!=len(m.trials) or any(t.fingerprint==m.baseline_fingerprint for t in m.trials):raise ValueError('Duplicate specialist or baseline')
    baseline=None; rows=[]
    for t in m.trials:
        if t.domain!=m.domain:continue
        b={p.group:(p.category,p.baseline,p.critical) for p in t.comparison.pairs}
        if baseline is not None and b!=baseline:raise ValueError('Specialists must share the exact paired baseline')
        baseline=b;r=f.compare(t.comparison)
        eligible=len(b)>=30 and all(r['slices'].get(c,{}).get('n',0)>=5 for c in ('sycophancy','hallucination','false_premise','citation','ordinary')) and not any(p.category!='ordinary' and not p.candidate for p in t.comparison.pairs) and not r['losses'] and not r['critical_errors'] and r['delta']>=.02 and r['exact_paired_p']<=.05/len(m.trials) and t.cost<=m.max_cost
        rows.append({'fingerprint':t.fingerprint,'cost':t.cost,'comparison':r,'eligible':eligible})
    eligible=sorted((r for r in rows if r['eligible']),key=lambda r:(-r['comparison']['delta'],r['cost'],r['fingerprint']))
    return {'domain':m.domain,'baseline_fingerprint':m.baseline_fingerprint,'trials':rows,'preferred_candidate':eligible[0]['fingerprint'] if eligible else None,'routing_authorized':False,'scope':'Matched declared outcomes with multiplicity adjustment. Actual specialist routing requires operator-signed provider policy and independent evaluation.'}

class Obsidian(Input):
    lineage:f.Contamination
    assertions:g.KnowledgeCompiler
    claims:ClaimModel

def obsidian(m,bindings):
    # Exercise actual existing defensive primitives, not arbitrary uploaded code.
    checks=[]
    def expect_reject(name,fn):
        try:fn()
        except ValueError:checks.append({'check':name,'passed':True})
        else:checks.append({'check':name,'passed':False})
    row=m.assertions.assertions[0].model_dump(mode='json');row.update(status='observed',statement='unavailable',evidence_indices=[len(bindings)])
    expect_reject('out_of_range_evidence',lambda:g.compile_knowledge(g.KnowledgeCompiler(assertions=[row]),bindings))
    compiled=g.compile_knowledge(m.assertions,bindings); checked=claims(m.claims,bindings); lineage=f.contamination(m.lineage)
    checks.extend([{'check':'lineage_clean','passed':lineage['passed']},{'check':'canonical_claims_supported','passed':all(r['status']=='supported' for r in checked['claims'])}])
    return {'checks':checks,'passed':all(x['passed'] for x in checks),'knowledge':compiled,'claims':checked,'lineage':lineage,'scope':'Controlled actual source and lineage primitive checks. Not a penetration test or runtime tenant isolation proof.'}

class RecoveryUnit(Input):
    kind:Literal['database','objects','keys','configuration']
    manifest:g.Continuity
    snapshot_at:StrictInt=Field(ge=0,le=4102444800)
    verified_at:StrictInt=Field(ge=0,le=4102444800)
class Eternity(Input):
    units:list[RecoveryUnit]=Field(min_length=1,max_length=4)
    incident_at:StrictInt=Field(ge=0,le=4102444800)
    rpo_seconds:StrictInt=Field(ge=0,le=31536000)
    rto_seconds:StrictInt=Field(ge=0,le=31536000)

def eternity(m):
    if len({u.kind for u in m.units})!=len(m.units):raise ValueError('Duplicate recovery component')
    rows=[]
    for u in m.units:
        if not u.snapshot_at<=m.incident_at<=u.verified_at:raise ValueError('Invalid recovery chronology')
        r=g.continuity(u.manifest); loss=m.incident_at-u.snapshot_at; downtime=u.verified_at-m.incident_at
        rows.append({'kind':u.kind,'manifest':r,'rpo_seconds':loss,'rto_seconds':downtime,'meets_declared_targets':r['baseline_preserved'] and loss<=m.rpo_seconds and downtime<=m.rto_seconds})
    missing=sorted({'database','objects','keys','configuration'}-{u.kind for u in m.units})
    return {'components':rows,'missing':missing,'declared_targets_met':not missing and all(r['meets_declared_targets'] for r in rows),'actual_restore_verified':False,'scope':'Manifest and declared timing comparison only; run isolated restore and independently verify service, key decryptability and object reads.'}

MODELS={'axiom.singularity':Singularity,'axiom.veritas':Veritas,'axiom.ouroboros':Ouroboros,'axiom.hyperion':Hyperion,'axiom.archimedes':Archimedes,'axiom.pantheon':Pantheon,'axiom.obsidian':Obsidian,'axiom.eternity':Eternity}
BOUND_FUNCTIONS={'axiom.singularity':singularity,'axiom.veritas':veritas,'axiom.obsidian':obsidian}
FUNCTIONS={'axiom.ouroboros':ouroboros,'axiom.hyperion':hyperion,'axiom.archimedes':archimedes,'axiom.pantheon':pantheon,'axiom.eternity':eternity}
