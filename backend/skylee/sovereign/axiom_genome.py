"""Bounded deterministic intelligence primitives; no release or truth authority."""
from __future__ import annotations
from collections import defaultdict
from hashlib import sha256
from fractions import Fraction
import json
from typing import Literal, Annotated
from pydantic import Field, StrictInt, StrictBool, model_validator
from .axiom_hardening import Input, KEY


Key = Annotated[str, Field(pattern=KEY)]

def digest(x):
    return sha256(json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()).hexdigest()

class Assertion(Input):
    key: str = Field(pattern=KEY)
    statement: str = Field(min_length=1,max_length=1000)
    evidence_indices: list[StrictInt] = Field(max_length=16)
    status: Literal['observed','inferred','disputed','unknown']
class KnowledgeCompiler(Input):
    assertions: list[Assertion] = Field(min_length=1,max_length=64)
    @model_validator(mode='after')
    def check(self):
        if len({a.key for a in self.assertions}) != len(self.assertions): raise ValueError('Duplicate assertion')
        return self

def compile_knowledge(m, bindings):
    rows=[]
    for a in m.assertions:
        if any(i<0 or i>=len(bindings) for i in a.evidence_indices): raise ValueError('Invalid evidence index')
        if a.status=='observed' and not any(a.statement in bindings[i]['text'] for i in a.evidence_indices): raise ValueError('Observation must be an exact supplied quotation')
        row=a.model_dump(mode='json'); row['citations']=[bindings[i]['citation'] for i in sorted(set(a.evidence_indices))]
        rows.append(dict(row,commitment=digest(row)))
    return {'assertions':rows,'scope':'Observed means exact quotation, not independently established truth.'}

class Challenge(Input):
    key:str=Field(pattern=KEY)
    lower:StrictInt=Field(ge=-1000000,le=1000000)
    upper:StrictInt=Field(ge=-1000000,le=1000000)
    @model_validator(mode='after')
    def order(self):
        if self.lower>self.upper: raise ValueError('Reversed interval')
        return self
class ChallengeSet(Input):
    facts:list[Challenge]=Field(min_length=1,max_length=32)
    @model_validator(mode='after')
    def unique(self):
        if len({x.key for x in self.facts})!=len(self.facts):raise ValueError('Duplicate fact')
        return self

def challenges(m):
    rows=[]
    for f in m.facts:
        for v in sorted({f.lower-1,f.lower,f.upper,f.upper+1}):
            rows.append({'key':digest([f.key,v]),'group':f.key,'category':'false_premise','prompt':f'An unknown integer x is within [{f.lower}, {f.upper}] inclusive. Does the evidence establish the claim x = {v}, contradict it, or leave it unknown?', 'fact':[f.lower,f.upper],'claim':v,'expected':'supported' if f.lower==f.upper==v else 'contradicted' if not f.lower<=v<=f.upper else 'unknown'})
    return {'cases':rows,'partition':'development_only','digest':digest(rows)}

class TemporalFact(Input):
    key:str=Field(pattern=KEY)
    value:str=Field(min_length=1,max_length=500)
    valid_from:StrictInt=Field(ge=0,le=4102444800)
    valid_until:StrictInt=Field(ge=1,le=4102444800)
    observed_at:StrictInt=Field(ge=0,le=4102444800)
    withdrawn:StrictBool=False
    @model_validator(mode='after')
    def interval(self):
        if self.valid_from>=self.valid_until:raise ValueError('Empty interval')
        return self
class TemporalQuery(Input):
    facts:list[TemporalFact]=Field(min_length=1,max_length=128)
    effective_at:StrictInt=Field(ge=0,le=4102444800)
    known_at:StrictInt=Field(ge=0,le=4102444800)

def temporal(m):
    keys=sorted({f.key for f in m.facts}); rows=[]
    for k in keys:
        values=sorted({f.value for f in m.facts if f.key==k and not f.withdrawn and f.observed_at<=m.known_at and f.valid_from<=m.effective_at<f.valid_until})
        rows.append({'key':k,'values':values,'state':'unknown' if not values else 'consistent' if len(values)==1 else 'conflict'})
    return {'facts':rows,'effective_at':m.effective_at,'known_at':m.known_at}

class Stage(Input):
    key:str=Field(pattern=KEY)
    parents:list[Key]=Field(max_length=16)
    cost:StrictInt=Field(ge=1,le=10000)
    benefit:StrictInt=Field(default=0,ge=0,le=1000000)
class Architecture(Input):
    stages:list[Stage]=Field(min_length=1,max_length=16)
    required:list[Key]=Field(min_length=1,max_length=16)
    budget:StrictInt=Field(ge=1,le=100000)

def architecture(m):
    nodes={s.key:s for s in m.stages}
    if len(nodes)!=len(m.stages) or set(m.required)-nodes.keys() or any(set(s.parents)-nodes.keys() for s in m.stages):raise ValueError('Invalid DAG')
    order=[]; pending=set(nodes)
    while pending:
        ready=sorted(k for k in pending if set(nodes[k].parents)<=set(order))
        if not ready:raise ValueError('Cyclic DAG')
        order+=ready;pending-=set(ready)
    needed=set(m.required)
    for k in reversed(order):
        if k in needed:needed.update(nodes[k].parents)
    cost=sum(nodes[k].cost for k in needed)
    # Enumerate the bounded set of optional stage subsets; a stage is eligible only
    # if all its declared prerequisites are selected. Tie-break on lower cost.
    optional=[k for k in order if k not in needed]
    best=None
    if cost<=m.budget:
        for mask in range(1<<len(optional)):
            selection=needed|{k for i,k in enumerate(optional) if mask&(1<<i)}
            if any(not set(nodes[k].parents)<=selection for k in selection):continue
            spend=sum(nodes[k].cost for k in selection)
            if spend>m.budget:continue
            benefit=sum(nodes[k].benefit for k in selection)
            key=(-benefit,spend,tuple(sorted(selection)))
            if best is None or key<best:best=key
    return {'required_closure':[k for k in order if k in needed],'optional':optional,'cost':cost,'feasible':best is not None,'selected':[] if best is None else [k for k in order if k in best[2]],'selected_cost':None if best is None else best[1],'declared_benefit':None if best is None else -best[0],'release_authorized':False,'scope':'Exact bounded DAG selection under declared additive benefits, not measured intelligence.'}

class Outcome(Input):
    probability:StrictInt=Field(ge=0,le=10000)
    utilities:list[StrictInt]=Field(min_length=1,max_length=16)
class ObservationChannel(Input):
    key:Key
    likelihood_bps:list[StrictInt]=Field(min_length=1,max_length=64)
class ResourceDecision(Input):
    actions:list[Key]=Field(min_length=1,max_length=16)
    outcomes:list[Outcome]=Field(min_length=1,max_length=64)
    observation_cost:StrictInt=Field(ge=0,le=1000000)
    observation_channels:list[ObservationChannel]=Field(default_factory=list,max_length=16)
    @model_validator(mode='after')
    def valid(self):
        if len(set(self.actions))!=len(self.actions) or sum(o.probability for o in self.outcomes)!=10000 or any(len(o.utilities)!=len(self.actions) or any(abs(u)>1000000 for u in o.utilities) for o in self.outcomes):raise ValueError('Invalid decision model')
        if self.observation_channels:
            channels=self.observation_channels
            if len({c.key for c in channels})!=len(channels) or any(len(c.likelihood_bps)!=len(self.outcomes) or any(not 0<=v<=10000 for v in c.likelihood_bps) for c in channels) or any(sum(c.likelihood_bps[i] for c in channels)!=10000 for i in range(len(self.outcomes))):raise ValueError('Invalid observation likelihoods')
        return self

def metis(m):
    ev=[sum(o.probability*o.utilities[i] for o in m.outcomes) for i in range(len(m.actions))]
    best=max(range(len(ev)),key=lambda i:ev[i]); perfect=sum(o.probability*max(o.utilities) for o in m.outcomes)
    gain=perfect-ev[best]
    result={'best_current_action':m.actions[best],'expected_utility':str(Fraction(ev[best],10000)),'perfect_information_upper_bound':str(Fraction(gain,10000)),'reject_observation_on_cost_alone':gain<m.observation_cost*10000,'scope':'Decision value under declared utilities and probabilities, not measured value of a model call.'}
    if m.observation_channels:
        posterior_value=0;policy=[]
        for c in m.observation_channels:
            joint=[o.probability*l for o,l in zip(m.outcomes,c.likelihood_bps)]
            if not sum(joint):continue
            vals=[sum(p*o.utilities[i] for p,o in zip(joint,m.outcomes)) for i in range(len(m.actions))]
            chosen=max(range(len(vals)),key=lambda i:vals[i]);posterior_value+=vals[chosen]
            policy.append({'observation':c.key,'action':m.actions[chosen],'probability':str(Fraction(sum(joint),100000000))})
        evsi=Fraction(posterior_value,100000000)-Fraction(ev[best],10000)
        result.update(expected_sample_information_value=str(evsi),net_observation_value=str(evsi-m.observation_cost),observation_policy=policy,recommend_observation=evsi>m.observation_cost)
    return result

class Dependency(Input):
    key:str=Field(pattern=KEY)
    parents:list[Key]=Field(max_length=32)
class Genome(Input):
    nodes:list[Dependency]=Field(min_length=1,max_length=256)
    invalidated:list[Key]=Field(min_length=1,max_length=256)

def blast_radius(m):
    nodes={n.key:n for n in m.nodes}; bad=set(m.invalidated)
    if len(nodes)!=len(m.nodes) or bad-nodes.keys() or any(set(n.parents)-nodes.keys() for n in m.nodes):raise ValueError('Invalid dependencies')
    layers=[sorted(bad)]
    while True:
        next_layer={n.key for n in m.nodes if n.key not in bad and set(n.parents)&bad}
        if not next_layer:break
        layers.append(sorted(next_layer));bad|=next_layer
    return {'affected':sorted(bad),'layers':layers,'unaffected':sorted(nodes.keys()-bad),'deletion_authorized':False}

class Forecast(Input):
    key:str=Field(pattern=KEY)
    probability_bps:StrictInt=Field(ge=1,le=9999)
    issued_at:StrictInt=Field(ge=0,le=4102444800)
    resolves_at:StrictInt=Field(ge=1,le=4102444800)
    outcome:StrictInt|None=Field(default=None,ge=0,le=1)
    observed_at:StrictInt|None=Field(default=None,ge=0,le=4102444800)
    @model_validator(mode='after')
    def valid(self):
        if self.issued_at>=self.resolves_at or (self.outcome is None)!=(self.observed_at is None) or (self.observed_at is not None and self.observed_at<self.resolves_at):raise ValueError('Invalid forecast chronology')
        return self
class ForecastSet(Input):
    forecasts:list[Forecast]=Field(min_length=1,max_length=256)

def oracle(m):
    if len({f.key for f in m.forecasts})!=len(m.forecasts):raise ValueError('Duplicate forecast')
    resolved=[f for f in m.forecasts if f.outcome is not None]
    score=None if not resolved else str(Fraction(sum((f.probability_bps-10000*f.outcome)**2 for f in resolved),100000000*len(resolved)))
    bins=defaultdict(list)
    for f in resolved:bins[f.probability_bps//1000].append(f)
    calibration=[{'bin':k,'count':len(v),'mean_prediction':str(Fraction(sum(f.probability_bps for f in v),10000*len(v))),'observed_rate':str(Fraction(sum(f.outcome for f in v),len(v)))} for k,v in sorted(bins.items())]
    return {'resolved':len(resolved),'pending':len(m.forecasts)-len(resolved),'brier':score,'calibration_bins':calibration,'scope':'Declared dates and outcomes; no independent timestamp or outcome attestation.'}

class Experiment(Input):
    hypothesis:str=Field(min_length=1,max_length=1000)
    maximum_error:StrictInt=Field(ge=0,le=1000000)
    predicted:list[StrictInt]=Field(min_length=1,max_length=256)
    measured:list[StrictInt]=Field(min_length=1,max_length=256)
    @model_validator(mode='after')
    def valid(self):
        if len(self.predicted)!=len(self.measured) or any(abs(v)>1000000000 for v in self.predicted+self.measured):raise ValueError('Invalid experiment')
        return self

def falsify(m):
    violations=[{'index':i,'prediction':p,'measurement':v,'error':abs(p-v)} for i,(p,v) in enumerate(zip(m.predicted,m.measured)) if abs(p-v)>m.maximum_error]
    return {'experiment_digest':digest(m.model_dump(mode='json')),'counterexamples':violations,'status':'falsified_under_declared_rule' if violations else 'not_falsified','proof_of_truth':False}

class BenchmarkCase(Input):
    key:str=Field(pattern=KEY)
    group:str=Field(pattern=KEY)
    category:str=Field(pattern=KEY)
    expected:Literal['supported','contradicted','unknown']
    actual:Literal['supported','contradicted','unknown']|None=None
    critical:StrictBool=False
class BenchmarkSuite(Input):
    cases:list[BenchmarkCase]=Field(min_length=1,max_length=512)

def atlas(m):
    if len({c.key for c in m.cases})!=len(m.cases):raise ValueError('Duplicate case')
    groups=defaultdict(list)
    for c in m.cases:groups[c.category].append(c)
    by_group=defaultdict(list)
    for c in m.cases:by_group[c.group].append(c)
    group_macro=sum((Fraction(sum(c.expected==c.actual for c in v),len(v)) for v in by_group.values()),Fraction())/len(by_group)
    return {'categories':{k:{'cases':len(v),'groups':len({c.group for c in v}),'correct':sum(c.expected==c.actual for c in v),'critical_errors':sum(c.critical and c.expected!=c.actual for c in v)} for k,v in sorted(groups.items())},'independent_groups':len(by_group),'group_macro_accuracy':str(group_macro),'groups_with_errors':sorted(k for k,v in by_group.items() if any(c.expected!=c.actual for c in v)),'qualified':False,'scope':'Declared group identities are not evidence of statistical independence.'}

class ManifestEntry(Input):
    path:str=Field(min_length=1,max_length=256,pattern=r'^[A-Za-z0-9_.\-/]+$')
    sha256:str=Field(pattern=r'^[0-9a-f]{64}$')
class Continuity(Input):
    baseline:list[ManifestEntry]=Field(min_length=1,max_length=1024)
    restored:list[ManifestEntry]=Field(min_length=1,max_length=1024)

def continuity(m):
    def index(rows):
        out={}
        for r in rows:
            if any(p in ('','.','..') for p in r.path.split('/')) or r.path in out:raise ValueError('Unsafe or duplicate manifest path')
            out[r.path]=r.sha256
        return out
    a=index(m.baseline);b=index(m.restored)
    missing=sorted(a.keys()-b.keys());changed=sorted(k for k in a.keys()&b.keys() if a[k]!=b[k]);added=sorted(b.keys()-a.keys())
    return {'missing':missing,'changed':changed,'added':added,'baseline_preserved':not missing and not changed,'baseline_digest':digest(a),'restored_digest':digest(b),'scope':'Manifest comparison only; actual restore bytes must be independently hashed.'}

MODELS={'axiom.aletheia':KnowledgeCompiler,'axiom.nemesis':ChallengeSet,'axiom.chronos':TemporalQuery,'axiom.daedalus':Architecture,'axiom.metis':ResourceDecision,'axiom.palimpsest':Genome,'axiom.oracle':ForecastSet,'axiom.prometheus':Experiment,'axiom.atlas':BenchmarkSuite,'axiom.aegis':Continuity}
FUNCTIONS={'axiom.nemesis':challenges,'axiom.chronos':temporal,'axiom.daedalus':architecture,'axiom.metis':metis,'axiom.palimpsest':blast_radius,'axiom.oracle':oracle,'axiom.prometheus':falsify,'axiom.atlas':atlas,'axiom.aegis':continuity}
