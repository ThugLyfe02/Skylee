"""AXIOM defensive model regression and reproducible-build receipt planning."""
from __future__ import annotations
from pydantic import Field, StrictBool, model_validator
from .axiom_math import Input
from .transition_systems import FiniteModel, CheckOptions, check_model, graph_index
from .axiom_protocol import Identifier, Digest, canonical, sha

class ProtectedTrace(Input):
    name:Identifier
    initial:Identifier
    actions:list[Identifier]=Field(max_length=64)
    required_final:list[Identifier]=Field(default_factory=list,max_length=64)
    forbidden_final:list[Identifier]=Field(default_factory=list,max_length=64)

class DefenseModel(Input):
    baseline:FiniteModel
    candidate:FiniteModel
    protected_traces:list[ProtectedTrace]=Field(min_length=1,max_length=32)
    assumptions:str=Field(min_length=20,max_length=3000)
    @model_validator(mode='after')
    def coherent(self):
        if set(self.baseline.propositions)!=set(self.candidate.propositions) or set(self.baseline.initial_states)!=set(self.candidate.initial_states):raise ValueError('Baseline and candidate require matching declared propositions and entry states')
        if {x.id:x.model_dump(mode='json') for x in self.baseline.invariants}!={x.id:x.model_dump(mode='json') for x in self.candidate.invariants}:raise ValueError('Candidate may not weaken, remove or replace invariant rules')
        if not self.baseline.invariants:raise ValueError('A defensive gate requires explicit invariants')
        if len({x.name for x in self.protected_traces})!=len(self.protected_traces):raise ValueError('Duplicate protected traces')
        for t in self.protected_traces:
            if t.initial not in self.baseline.initial_states or not set(t.required_final+t.forbidden_final)<=set(self.baseline.propositions) or set(t.required_final)&set(t.forbidden_final):raise ValueError('Invalid protected trace expectation')
        return self

def evaluate_trace(model,t):
    states,edges=graph_index(model);state=t.initial;path=[state]
    for action in t.actions:
        edge=next((e for e in edges[state] if e.action==action),None)
        if edge is None:return {'passed':False,'path':path,'missing_action':action}
        state=edge.target;path.append(state)
    facts=set(states[state].facts);missing=sorted(set(t.required_final)-facts);forbidden=sorted(set(t.forbidden_final)&facts)
    return {'passed':not missing and not forbidden,'path':path,'missing_final':missing,'forbidden_final':forbidden}

def defense(m):
    opts=CheckOptions(horizon=64,mode='exhaustive',max_counterexamples=8)
    baseline=check_model(m.baseline,opts);candidate=check_model(m.candidate,opts)
    traces=[{'name':t.name,'baseline':evaluate_trace(m.baseline,t),'candidate':evaluate_trace(m.candidate,t)} for t in m.protected_traces]
    passed=(baseline['status']=='counterexample_found' and baseline['reachable_safety_complete'] and candidate['status']=='no_violation_in_explored_traces' and candidate['reachable_safety_complete'] and all(t['baseline']['passed'] and t['candidate']['passed'] for t in traces))
    return {'baseline':baseline,'candidate':candidate,'protected_traces':traces,'model_regression_gate_passed':passed,'automatic_release':False,'scope':'Finite reviewed baseline and candidate transition systems. No uploaded code execution, exploit synthesis, deployment, or production security certification.'}

class Component(Input):
    name:Identifier
    source_sha256:Digest
    environment_sha256:Digest
    dependencies:list[Identifier]=Field(default_factory=list,max_length=32)
    required_checks:list[Identifier]=Field(min_length=1,max_length=16)

class BuildObservation(Input):
    component:Identifier
    executor:Identifier
    source_sha256:Digest
    environment_sha256:Digest
    artifact_sha256:Digest
    checks:dict[Identifier,StrictBool]=Field(min_length=1,max_length=16)

class FactoryModel(Input):
    components:list[Component]=Field(min_length=1,max_length=32)
    observations:list[BuildObservation]=Field(default_factory=list,max_length=64)
    assumptions:str=Field(min_length=20,max_length=3000)
    @model_validator(mode='after')
    def coherent(self):
        names={c.name for c in self.components}
        if len(names)!=len(self.components):raise ValueError('Duplicate component')
        for c in self.components:
            if c.name in c.dependencies or not set(c.dependencies)<=names or len(set(c.dependencies))!=len(c.dependencies) or len(set(c.required_checks))!=len(c.required_checks):raise ValueError('Invalid dependency or duplicate required check')
        if any(o.component not in names for o in self.observations) or len({(o.component,o.executor) for o in self.observations})!=len(self.observations):raise ValueError('Unrecognized component or duplicate executor observation')
        return self

def factory(m):
    remaining={c.name:c for c in m.components};done=set();waves=[]
    while remaining:
        wave=sorted(name for name,c in remaining.items() if set(c.dependencies)<=done)
        if not wave:raise ValueError('Cyclic build dependency graph')
        waves.append(wave);done.update(wave)
        for name in wave:del remaining[name]
    report=[]
    for c in sorted(m.components,key=lambda c:c.name):
        observations=[o for o in m.observations if o.component==c.name]
        valid=all(o.source_sha256==c.source_sha256 and o.environment_sha256==c.environment_sha256 and set(o.checks)==set(c.required_checks) and all(o.checks.values()) for o in observations)
        consistent=len({o.artifact_sha256 for o in observations})==1
        qualified=len(observations)>=2 and valid and consistent
        report.append({'component':c.name,'observation_count':len(observations),'reported_checks_pass':bool(observations) and valid,'reported_artifacts_match':bool(observations) and consistent,'reported_gate_passed':qualified})
    manifest=[c.model_dump(mode='json') for c in sorted(m.components,key=lambda c:c.name)]
    return {'manifest_sha256':sha(canonical(manifest)),'build_waves':waves,'components':report,'reported_gate_passed':all(x['reported_gate_passed'] for x in report),'deployment_authorized':False,'scope':'Deterministic dependency and declared receipt comparison. Executor identities and checks are caller assertions, not independently executed or signed build evidence. No infrastructure provisioned.'}
