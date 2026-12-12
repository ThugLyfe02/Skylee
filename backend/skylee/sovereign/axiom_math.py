"""Bounded AXIOM numerical primitives. No model or network I/O."""
from __future__ import annotations
import math
from fractions import Fraction
from typing import Annotated
import numpy as np
from scipy.special import logsumexp
from scipy.optimize import linear_sum_assignment
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator

class Input(BaseModel):
    model_config = ConfigDict(extra='forbid', allow_inf_nan=False)

Number = Annotated[float, Field(ge=-1e6, le=1e6)]
Probability = Annotated[float, Field(ge=0, le=1)]
Positive = Annotated[float, Field(gt=0, le=1e6)]
Name = Annotated[str, Field(min_length=1, max_length=100)]

class WorldModel(Input):
    hypotheses: list[Name] = Field(min_length=2,max_length=32)
    prior: list[Probability] = Field(min_length=2,max_length=32)
    likelihoods: list[list[Probability]] = Field(max_length=128)
    # Each observation row is P(observation | hypothesis), not a distribution over hypotheses.
    assumptions: str = Field(min_length=20,max_length=3000)
    @model_validator(mode='after')
    def shape(self):
        n=len(self.hypotheses)
        if len(set(self.hypotheses))!=n or len(self.prior)!=n or not math.isclose(sum(self.prior),1,abs_tol=1e-10,rel_tol=0):
            raise ValueError('Distinct hypotheses and normalized prior required')
        if any(len(row)!=n for row in self.likelihoods): raise ValueError('Likelihood width mismatch')
        return self

def free_energy(m:WorldModel):
    prior=np.array(m.prior,dtype=float); logp=np.full_like(prior,-np.inf)
    np.log(prior,out=logp,where=prior>0)
    loglik=np.zeros_like(prior)
    for row in m.likelihoods:
        vals=np.array(row); terms=np.full_like(vals,-np.inf); np.log(vals,out=terms,where=vals>0); loglik+=terms
    joint=logp+loglik; z=float(logsumexp(joint))
    if not math.isfinite(z): raise ValueError('Observations impossible under all prior-supported hypotheses')
    posterior=np.exp(joint-z); mask=posterior>0
    kl=float(np.sum(posterior[mask]*(np.log(posterior[mask])-logp[mask])))
    surprise=float(-np.sum(posterior[mask]*loglik[mask]))
    entropy=lambda p: float(-np.sum(p[p>0]*np.log(p[p>0])))
    return {'posterior':dict(zip(m.hypotheses,posterior.tolist())), 'prior_entropy_nats':entropy(prior), 'posterior_entropy_nats':entropy(posterior), 'kl_to_prior_nats':kl, 'expected_negative_log_likelihood':surprise,'free_energy_nats':kl+surprise,'negative_log_evidence':-z,'identity_error':abs(kl+surprise+z),'scope':'Exact finite Bayesian update under conditionally independent declared observations; no learned world model or thermodynamic claim.'}

class Section(Input):
    name: Name
    values: list[Number] = Field(min_length=1,max_length=8)
    precision: Annotated[float,Field(ge=1e-6,le=1e6)] = 1

class Overlap(Input):
    source: Name
    target: Name
    source_map: list[list[Number]] = Field(min_length=1,max_length=8)
    target_map: list[list[Number]] = Field(min_length=1,max_length=8)

class SheafModel(Input):
    sections: list[Section] = Field(min_length=2,max_length=24)
    overlaps: list[Overlap] = Field(min_length=1,max_length=48)
    assumptions: str = Field(min_length=20,max_length=3000)
    @model_validator(mode='after')
    def shape(self):
        dims={s.name:len(s.values) for s in self.sections}
        if len(dims)!=len(self.sections): raise ValueError('Duplicate sections')
        for e in self.overlaps:
            if e.source==e.target or e.source not in dims or e.target not in dims or len(e.source_map)!=len(e.target_map): raise ValueError('Invalid overlap')
            if any(len(r)!=dims[e.source] for r in e.source_map) or any(len(r)!=dims[e.target] for r in e.target_map): raise ValueError('Restriction-map dimension mismatch')
        return self

def glue(m:SheafModel):
    offsets={}; pos=0; values=[]; weights=[]
    for s in m.sections:
        offsets[s.name]=slice(pos,pos+len(s.values)); pos+=len(s.values); values.extend(s.values); weights.extend([s.precision]*len(s.values))
    rows=[]; ranges=[]
    for e in m.overlaps:
        a=np.zeros((len(e.source_map),pos)); a[:,offsets[e.source]]=e.source_map; a[:,offsets[e.target]]=-np.array(e.target_map); ranges.append((len(rows),len(rows)+len(a))); rows.extend(a)
    d=np.array(rows); x=np.array(values); w=np.array(weights); whitened=d/np.sqrt(w)
    _, singular, vh=np.linalg.svd(whitened,full_matrices=False)
    tol=max(whitened.shape)*np.finfo(float).eps*(singular[0] if len(singular) else 0)
    rank=int(np.sum(singular>tol)); basis=vh[:rank]; z=np.sqrt(w)*x; fit=(z-basis.T@(basis@z))/np.sqrt(w)
    residual=d@x; remaining=d@fit
    if np.linalg.norm(remaining)>1e-7*max(1,np.linalg.norm(d)*np.linalg.norm(x)): raise ValueError('Numerical gluing residual exceeds tolerance')
    return {'rank':rank,'h0_dimension':pos-rank,'h1_dimension_graph_only':len(rows)-rank,'raw_residual_l2':float(np.linalg.norm(residual)),'projected_residual_l2':float(np.linalg.norm(remaining)),'rank_tolerance':float(tol),'weighted_adjustment_squared':float(np.sum(w*(fit-x)**2)), 'sections':[{'name':s.name,'original':s.values,'nearest_consistent':fit[offsets[s.name]].tolist()} for s in m.sections], 'overlaps':[{'source':e.source,'target':e.target,'residual':residual[a:b].tolist()} for e,(a,b) in zip(m.overlaps,ranges)],'scope':'Numerical cellular sheaf on a graph (no 2-cells). H1 dimension is topology, not evidence of deception; observed incompatibility is measured by the restriction residual.'}

class Policy(Input):
    name:Name
    drift: Number
    cost: Annotated[float,Field(ge=0,le=1e6)] = 0

class ForkModel(Input):
    initial:Number
    volatility: Annotated[float,Field(ge=0,le=1e6)]
    autoregression: Annotated[float,Field(ge=-1,le=1)] = 1
    horizon:StrictInt=Field(ge=1,le=36)
    paths:StrictInt=Field(default=1024,ge=64,le=4096)
    seed:StrictInt=Field(ge=0,le=2**32-2)
    floor:Number
    policies:list[Policy]=Field(min_length=2,max_length=16)
    assumptions:str=Field(min_length=20,max_length=3000)
    @model_validator(mode='after')
    def unique(self):
        if len({p.name for p in self.policies})!=len(self.policies): raise ValueError('Duplicate policies')
        return self

def _roll(m,seed):
    shocks=np.random.Generator(np.random.PCG64(seed)).normal(size=(m.paths,m.horizon))*m.volatility
    results=[]
    for p in m.policies:
        x=np.full(m.paths,m.initial-p.cost); minimum=x.copy()
        for j in range(m.horizon):
            x=m.autoregression*x+p.drift+shocks[:,j]; minimum=np.minimum(minimum,x)
        results.append((x,minimum>=m.floor))
    return results

def fork(m:ForkModel):
    training=_roll(m,m.seed); winner=max(range(len(training)),key=lambda i:(float(training[i][1].mean()),float(training[i][0].mean()),-i))
    heldout=_roll(m,m.seed+1)[winner]; terminal,survival=heldout; n=m.paths; phat=float(survival.mean()); z=1.959963984540054; den=1+z*z/n; center=(phat+z*z/(2*n))/den; radius=z*math.sqrt(phat*(1-phat)/n+z*z/(4*n*n))/den
    return {'training':[{'policy':p.name,'survival':float(s.mean()),'terminal_mean':float(x.mean())} for p,(x,s) in zip(m.policies,training)],'selected_policy':m.policies[winner].name,'heldout':{'paths':n,'survival':phat,'wilson_95':[max(0,center-radius),min(1,center+radius)],'terminal_quantiles':dict(zip(['p05','p50','p95'],np.quantile(terminal,[.05,.5,.95]).tolist()))},'scope':'Seeded discrete stochastic recurrence with paired shocks for policy comparison and independent held-out paths for selected policy; not empirical future probabilities.'}

class MatchModel(Input):
    capabilities:list[Name]=Field(min_length=1,max_length=64)
    requirements:list[Name]=Field(min_length=1,max_length=64)
    scores:list[list[Probability]]=Field(min_length=1,max_length=64)
    eligible:list[list[StrictBool]]=Field(min_length=1,max_length=64)
    minimum_score:Probability=.5
    assumptions:str=Field(min_length=20,max_length=3000)
    @model_validator(mode='after')
    def shape(self):
        n=len(self.requirements); k=len(self.capabilities)
        if len(set(self.requirements))!=n or len(set(self.capabilities))!=k or len(self.scores)!=k or len(self.eligible)!=k or any(len(r)!=n for r in self.scores+self.eligible): raise ValueError('Matching shape or labels invalid')
        return self

def match(m:MatchModel):
    scores=np.array(m.scores); eligible=np.array(m.eligible)&(scores>=m.minimum_score)&(scores>0)
    utility=np.where(eligible,scores,-1.0); extended=np.concatenate((utility,np.zeros((len(m.capabilities),len(m.capabilities)))),axis=1)
    rows,cols=linear_sum_assignment(extended,maximize=True)
    pairs=[{'capability':m.capabilities[i],'requirement':m.requirements[j],'score':float(scores[i,j])} for i,j in zip(rows,cols) if j<len(m.requirements) and eligible[i,j]]
    return {'matches':pairs,'total_score':sum(p['score'] for p in pairs),'unmatched_requirements':sorted(set(m.requirements)-{p['requirement'] for p in pairs}),'scope':'Optimal one-to-one matching on declared eligible edges and supplied scores; no live opportunity discovery or success prediction.'}

class Interval(Input):
    lower:str=Field(min_length=1,max_length=80,pattern=r'^-?\d+(?:\.\d+|/\d+)?$')
    upper:str=Field(min_length=1,max_length=80,pattern=r'^-?\d+(?:\.\d+|/\d+)?$')
    @model_validator(mode='after')
    def ordered(self):
        if exact_number(self.lower)>exact_number(self.upper):raise ValueError('Reversed interval')
        return self


def exact_number(value):
    try:q=Fraction(value)
    except (ValueError,ZeroDivisionError) as exc:raise ValueError('Invalid rational number') from exc
    if abs(q)>10**12 or max(abs(q.numerator).bit_length(),q.denominator.bit_length())>256:raise ValueError('Rational bound exceeded')
    return q


class Premise(Input):
    key:Name
    statement:str=Field(min_length=1,max_length=1000)
    unit:Name
    required:Interval
    observed:Interval|None=None
    evidence_indices:list[StrictInt]=Field(default_factory=list,max_length=16)
    @model_validator(mode='after')
    def distinct(self):
        if len(set(self.evidence_indices))!=len(self.evidence_indices) or any(x<0 or x>15 for x in self.evidence_indices):raise ValueError('Invalid evidence indices')
        if self.observed is not None and not self.evidence_indices:raise ValueError('Observed bounds require explicit evidence references')
        return self

class PremiseModel(Input):
    premises:list[Premise]=Field(min_length=1,max_length=32)
    assumptions:str=Field(min_length=20,max_length=3000)
    @model_validator(mode='after')
    def distinct(self):
        if len({p.key for p in self.premises})!=len(self.premises):raise ValueError('Duplicate premise identifiers')
        return self


def assess_premises(m:PremiseModel):
    rows=[]
    for p in m.premises:
        lo,hi=exact_number(p.required.lower),exact_number(p.required.upper)
        status='unknown';gap=None
        if p.observed is not None:
            a,b=exact_number(p.observed.lower),exact_number(p.observed.upper)
            if b<lo or a>hi:
                status='contradicted_by_declared_bounds';gap=str(max(lo-b,a-hi))
            elif lo<=a<=b<=hi:
                status='supported_by_declared_bounds';gap='0'
            else:status='inconclusive_overlap';gap='0'
        rows.append({'key':p.key,'statement':p.statement,'unit':p.unit,'status':status,'minimum_disjoint_gap':gap,'evidence_indices':p.evidence_indices})
    return {'premises':rows,'counts':{s:sum(x['status']==s for x in rows) for s in ('unknown','contradicted_by_declared_bounds','supported_by_declared_bounds','inconclusive_overlap')},'scope':'Exact rational interval comparison under a supplied unit-consistent interpretation. Evidence spans are bound separately; truth of extracted numbers and semantic entailment are not established.'}

class Bargain(Input):
    name:Name
    utilities:list[tuple[Number,Number]]=Field(min_length=1,max_length=32)

class NegotiationModel(Input):
    scenarios:list[Name]=Field(min_length=1,max_length=32)
    probabilities:list[Probability]=Field(min_length=1,max_length=32)
    reservation_utilities:list[tuple[Number,Number]]=Field(min_length=1,max_length=32)
    alternatives:list[Bargain]=Field(min_length=2,max_length=32)
    assumptions:str=Field(min_length=20,max_length=3000)
    @model_validator(mode='after')
    def coherent(self):
        n=len(self.scenarios)
        if len(set(self.scenarios))!=n or len(self.probabilities)!=n or len(self.reservation_utilities)!=n or any(len(a.utilities)!=n for a in self.alternatives) or len({a.name for a in self.alternatives})!=len(self.alternatives):raise ValueError('Scenario/alternative dimensions or identifiers invalid')
        if not math.isclose(sum(self.probabilities),1,abs_tol=1e-10,rel_tol=0):raise ValueError('Scenario probabilities must sum to one')
        return self


def negotiate(m:NegotiationModel):
    probabilities=np.array(m.probabilities);active=probabilities>0; reservation=np.array(m.reservation_utilities)
    rows=[]
    for option in m.alternatives:
        gains=np.array(option.utilities)-reservation
        robust=bool(np.all(gains[active]>=0))
        rows.append({'name':option.name,'robust_participation':robust,'expected_gains':(probabilities@gains).tolist(),'worst_case_gains':gains[active].min(axis=0).tolist(),'expected_nash_product':float(probabilities@np.prod(gains,axis=1)) if robust else None,'violated_scenarios':[m.scenarios[i] for i,g in enumerate(gains) if active[i] and np.any(g<0)]})
    feasible=[x for x in rows if x['robust_participation']]
    frontier=[a['name'] for a in feasible if not any(all(x>=y for x,y in zip(b['expected_gains'],a['expected_gains'])) and any(x>y for x,y in zip(b['expected_gains'],a['expected_gains'])) for b in feasible)]
    chosen=max(feasible,key=lambda x:(x['expected_nash_product'],sum(x['expected_gains']),x['name']))['name'] if feasible else None
    return {'alternatives':rows,'expected_gain_pareto_frontier':frontier,'selected_robust_option':chosen,'scope':'Declared two-party scenario utilities and participation constraints. No inferred personality, covert persuasion, or guarantee of acceptance.'}

class RegressionTask(Input):
    name:Name
    train_x:list[list[Number]]=Field(min_length=1,max_length=32)
    train_y:list[Number]=Field(min_length=1,max_length=32)
    test_x:list[list[Number]]=Field(min_length=1,max_length=32)
    test_y:list[Number]=Field(min_length=1,max_length=32)

class MetaModel(Input):
    dimensions:StrictInt=Field(ge=1,le=16)
    training_tasks:list[RegressionTask]=Field(min_length=2,max_length=16)
    evaluation_tasks:list[RegressionTask]=Field(min_length=2,max_length=16)
    inner_steps:StrictInt=Field(default=3,ge=1,le=8)
    rounds:StrictInt=Field(default=8,ge=1,le=32)
    learning_rate:Annotated[float,Field(gt=0,le=1)]=.1
    meta_rate:Annotated[float,Field(gt=0,le=1)]=.2
    gradient_clip:Positive=1
    assumptions:str=Field(min_length=20,max_length=3000)
    @model_validator(mode='after')
    def coherent(self):
        tasks=self.training_tasks+self.evaluation_tasks
        if len({t.name for t in tasks})!=len(tasks):raise ValueError('Training and evaluation tasks must have distinct identifiers')
        for t in tasks:
            if len(t.train_x)!=len(t.train_y) or len(t.test_x)!=len(t.test_y) or any(len(x)!=self.dimensions for x in t.train_x+t.test_x):raise ValueError('Regression task dimension mismatch')
            if set(zip(map(tuple,t.train_x),t.train_y)) & set(zip(map(tuple,t.test_x),t.test_y)):raise ValueError('Exact within-task train/test example overlap')
            if any(abs(v)>100 for x in t.train_x+t.test_x for v in x) or any(abs(v)>100 for v in t.train_y+t.test_y):raise ValueError('Meta-learning fixture magnitude exceeds bound')
        train_rows={(tuple(x),y) for t in self.training_tasks for x,y in zip(t.train_x+t.test_x,t.train_y+t.test_y)}
        eval_rows={(tuple(x),y) for t in self.evaluation_tasks for x,y in zip(t.train_x+t.test_x,t.train_y+t.test_y)}
        if train_rows & eval_rows:raise ValueError('Exact training/evaluation example overlap')
        return self


def meta_adapt(m:MetaModel):
    def adapt(initial,t):
        w=initial.copy();x=np.array(t.train_x);y=np.array(t.train_y)
        for _ in range(m.inner_steps):
            g=(2/len(y))*x.T@(x@w-y);norm=float(np.linalg.norm(g));w-=m.learning_rate*g*min(1,m.gradient_clip/max(norm,1e-30))
        return w
    def loss(w,t):return float(np.mean((np.array(t.test_x)@w-np.array(t.test_y))**2))
    initial=np.zeros(m.dimensions);weights=initial.copy()
    for _ in range(m.rounds):
        updates=[adapt(weights,t)-weights for t in m.training_tasks];weights+=m.meta_rate*np.mean(updates,axis=0)
    rows=[{'task':t.name,'zero_initialization_adapted_loss':loss(adapt(initial,t),t),'meta_initialization_adapted_loss':loss(adapt(weights,t),t)} for t in m.evaluation_tasks]
    baseline=sum(x['zero_initialization_adapted_loss'] for x in rows)/len(rows);candidate=sum(x['meta_initialization_adapted_loss'] for x in rows)/len(rows)
    return {'initialization':weights.tolist(),'heldout':rows,'baseline_mean_loss':baseline,'candidate_mean_loss':candidate,'observed_improvement':baseline-candidate,'automatic_promotion':False,'scope':'Owner-scoped finite linear-regression Reptile experiment. No cross-tenant aggregation, LoRA training, privacy proof or generalization claim.'}
