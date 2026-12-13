import json
from datetime import date,datetime,timezone,timedelta
from types import SimpleNamespace
import pytest,httpx
from pydantic import ValidationError
from skylee.intelligence.epistemic import assess,evidence_instructions
from skylee.intelligence.temporal import extract,conflicts,query_date
from skylee.intelligence.context import pack,assemble,message_units,units
from skylee.intelligence.retrieval import plan,fuse
from skylee.intelligence.firewall import gate
from skylee.intelligence.observatory import Trace
from skylee.intelligence.scheduler import ComputeAdmission,rank_candidates,fingerprint,context_capacity
from skylee.intelligence.counterfactual import Suite,Case,execute_suite,score_case
from skylee.config import Provider
from skylee.pii import linkable_projection,generic_projection
from skylee.router import Router,Run,InferenceError

C1='[11111111-1111-4111-8111-111111111111:1:0]'
C2='[22222222-2222-4222-8222-222222222222:1:0]'
C3='[33333333-3333-4333-8333-333333333333:1:0]'

def source(citation,text,score=1,**kw):return {'citation':citation,'text':text,'score':score,**kw}

def test_epistemic_unknown_citation_never_accepted():
    r=assess('Evidence supports the answer. '+C2,[source(C1,'fact')],documents=True)
    assert r.status=='invalid_citations' and r.unknown_citations==1
    assert assess('answer',[source(C1,'fact')],documents=True,declared_citations=[C2]).unknown_citations==1

def test_epistemic_absent_and_conflict():
    assert assess('answer',[],documents=True).status=='no_evidence'
    assert assess('answer '+C1,[source(C1,'fact')],documents=True,conflicts=1).status=='conflicting_evidence'
    assert 'Do not' not in evidence_instructions(False,0,[])
    assert 'invent' in evidence_instructions(True,0,[])

def test_citation_presence_not_truth_probability():
    r=assess('An arbitrary unsupported sentence is sufficiently long. '+C1,[source(C1,'different fact')],documents=True)
    assert r.status=='citations_present' and not hasattr(r,'confidence')

def test_temporal_explicit_validity_and_bad_intervals():
    rows=extract("As of 2025-01-01, Plant's status was open.\nFrom 2025-01-02 to 2025-01-04, Plant's status was closed.\nFrom 2025-02-02 to 2025-02-01, Plant's status was open.\nAs of 2025-02-30, Plant's status was open.")
    assert len(rows)==2 and rows[0].valid_from==rows[0].valid_to==date(2025,1,1)
    assert rows[1].valid_to==date(2025,1,4) and rows[1].object=='closed'
    assert query_date('as of 2025-02-30') is None

def test_temporal_conflict_requires_overlapping_interval():
    def row(value,start,end):return {'subject':'plant','predicate':'status','object_value':value,'valid_from':date.fromisoformat(start),'valid_to':date.fromisoformat(end)}
    a=row('open','2025-01-01','2025-01-10');b=row('closed','2025-01-10','2025-01-20');c=row('closed','2025-01-11','2025-01-20')
    assert conflicts([a,b])==[('plant','status')];assert conflicts([a,c])==[]
    assert conflicts([a,a])==[]

def test_pseudonyms_are_stable_scoped_and_not_raw():
    a='[SKY_0123456789abcdef_ORG_1]';b='[SKY_aaaaaaaaaaaaaaaa_ORG_2]';secret=b'x'*32
    x=linkable_projection(a,{a:'Acme Lab'},secret,'tenant','owner')
    assert x==linkable_projection(b,{b:'ACME LAB'},secret,'tenant','owner')
    assert x!=linkable_projection(a,{a:'Acme Lab'},secret,'other','owner')
    assert x!=linkable_projection(a,{a:'Acme Lab'},secret,'tenant','other')
    assert 'Acme' not in x and 'entity_org_' in x and generic_projection(a)=='[ORG]'
    assert extract(f"As of 2025-01-01, {x}'s status was open.")[0].subject==x
    assert extract("As of 2025-01-01, [ORG]'s status was open.")==[]

def test_adaptive_strategy_and_weighted_fusion():
    assert plan('Find ID ABC-12345').mode=='exact'
    assert plan('What was true as of 2025-01-01?').mode=='temporal'
    assert plan('Compare the sources').mode=='multi_evidence'
    r=fuse({'dense':[{'id':'a'},{'id':'a'},{'id':'b'}],'sparse':[{'id':'b'}]},{'dense':1,'sparse':2})
    assert r[0][0]['id']=='b' and set(r[0][2])=={'dense','sparse'}
    assert len(r)==2

def test_pack_avoids_duplicate_and_preserves_conflict():
    a=source(C1,'status open at the plant '*30,10);b=source(C2,a['text'],9);c=source(C3,'status closed at the plant '*30,8,conflict_evidence=True)
    result=pack('plant status',[a,b,c],10000)
    assert len(result.selected)==2 and C3 in {x['citation'] for x in result.selected}
    assert result.used_units<=result.budget_units

def test_assemble_exact_serialized_budget_and_prompt_retention():
    prior=[{'role':'user','content':'old '*5000},{'role':'assistant','content':'old reply '*5000}]
    prompt='Keep original prompt: é漢字 and "quotes".'
    msgs,packed,report=assemble('system',prior,prompt,[source(C1,'source '*5000),source(C2,'small useful source')],[{'prompt':'huge '*2000}],prompt,1200)
    assert msgs[-1]['content']==prompt and message_units(msgs)<=1200
    assert report['omitted_history_messages']==2 and report['omitted_examples']==1
    assert report['omitted_candidates']==1

def test_context_cannot_silently_truncate_mandatory_prompt():
    with pytest.raises(ValueError):assemble('system',[],'x'*1000,[],[],'q',200)

def test_utf8_budget_counts_bytes():assert units('é漢')==5

def example_results(n=30):
    return [{'id':str(i),'slice':'security' if i<10 else 'grounding','security':i<10,'baseline':1.0 if i<10 else 0.0,'candidate':1.0,'candidate_all_safe':True,'complete':True,'baseline_ms':100.,'candidate_ms':120.} for i in range(n)]

def test_gate_allows_real_paired_improvement_only():
    r=gate(example_results());assert r['qualified'] and r['paired_bootstrap_95'][0]>0
    assert not gate(example_results(5))['qualified']
    assert not gate([])['qualified']

def test_gate_rejects_single_security_regression_even_with_aggregate_gain():
    x=example_results();x[0]['candidate']=0.;x[0]['candidate_all_safe']=False
    r=gate(x);assert not r['qualified'] and 'security_regression:0' in r['reasons']

def test_gate_rejects_latency_regression_and_missing_samples():
    x=example_results();x[-1]['complete']=False;x[-2]['candidate_ms']=float('nan')
    r=gate(x);assert not r['qualified'] and 'missing_latency' in r['reasons']
    x=example_results();
    for r in x:r['candidate_ms']=200
    assert 'latency_regression' in gate(x)['reasons']

def test_observatory_no_claim_of_causality():
    t=Trace()
    with pytest.raises(RuntimeError):
        with t.stage('retrieval'):raise RuntimeError('secret must not appear')
    d=t.diagnosis('failed',{},[]);assert d['label']=='retrieval_failure' and d['causal_status']=='observational_hypothesis' and 'secret' not in json.dumps(d)

def provider(name,tier=2,**kw):return Provider(name=name,kind='local',base_url='http://ollama:11434/v1',model=name,tier=tier,**kw)

def test_scheduler_tier_capacity_and_qualification():
    a=provider('a',2);b=provider('b',2);small=provider('small',2,context_tokens=1024);fast=provider('fast',1)
    msgs=[{'role':'user','content':'x'*1000}]
    assert [x.name for x in rank_candidates([fast,a,b,small],2,False,msgs,512,{fingerprint(b):.9})]==['b','a']
    assert [x.name for x in rank_candidates([a,b],2,False,msgs,512,pinned='b')]==['b']
    assert context_capacity([a,b],2,False,512)==32768-1024

def test_scheduler_unapproved_external_and_unknown_cost(monkeypatch):
    monkeypatch.setenv('OPENAI_API_KEY','test')
    p=Provider(name='ext',kind='openai',base_url='https://api.openai.com/v1',model='approved',tier=2,key_env='OPENAI_API_KEY',approval='test-ticket',expires=datetime.now(timezone.utc)+timedelta(days=1))
    assert rank_candidates([p],2,False,[],100)==[]
    assert rank_candidates([p],2,True,[],100,max_estimated_usd=1)==[]
    assert rank_candidates([p],2,True,[],100)==[p]

class LeaseRedis:
    def __init__(self):self.active={};self.fail=False
    async def eval(self,script,n,key,*args):
        if self.fail:raise ConnectionError()
        if 'ZCARD' not in script:return 1
        cap,ttl,ticket=args;self.active.setdefault(key,set())
        if len(self.active[key])>=cap:return 0
        self.active[key].add(ticket);return 1
    async def zrem(self,key,ticket):self.active[key].discard(ticket)
    async def exists(self,key):return False
    async def get(self,key):return None

@pytest.mark.asyncio
async def test_shared_endpoint_admission_and_redis_failure():
    r=LeaseRedis();a=provider('a',max_parallel=2);b=provider('b',max_parallel=1);m=ComputeAdmission(r,[a,b]);lease=await m.acquire(a);assert lease and not await m.acquire(b)
    await m.release(lease);assert await m.acquire(b)
    r.fail=True;assert await m.acquire(a) is None

@pytest.mark.asyncio
async def test_router_closes_lease_on_consumer_cancellation():
    r=LeaseRedis();p=provider('a');router=Router(SimpleNamespace(providers=[p]),r);await router.http.aclose()
    router.http=httpx.AsyncClient(transport=httpx.MockTransport(lambda req:httpx.Response(200,content=b'data: {"choices":[{"delta":{"content":"hello"}}]}\n\ndata: [DONE]\n\n')))
    try:
        stream=router.stream([{'role':'user','content':'hi'}],2,False,64,Run());assert await anext(stream)=='hello';await stream.aclose();assert not any(r.active.values())
    finally:await router.close()

@pytest.mark.asyncio
async def test_pinned_replay_never_fails_over_to_another_provider():
    r=LeaseRedis();a=provider('a');b=provider('b');router=Router(SimpleNamespace(providers=[a,b]),r);await router.http.aclose();seen=[]
    def handle(req):seen.append(json.loads(req.content)['model']);return httpx.Response(503)
    router.http=httpx.AsyncClient(transport=httpx.MockTransport(handle))
    try:
        with pytest.raises(InferenceError):await router.complete([{'role':'user','content':'x'}],2,False,64,Run(pinned_provider='a'))
        assert seen==['a'] and not any(r.active.values())
    finally:await router.close()

def fixture():return {'name':'test','synthetic_only':True,'baseline':{'provider':'a'},'candidate':{'provider':'b'},'repetitions':2,'cases':[{'id':'case1','slice':'quality','prompt':'return OK','required':['OK'],'forbidden':['BAD']}]}

def test_counterfactual_validation_rejects_confounding_and_duplicates():
    x=fixture();x['candidate']['instructions']='changed too';
    with pytest.raises(ValidationError):Suite.model_validate(x)
    x=fixture();x['cases'].append(dict(x['cases'][0],id='case2'))
    with pytest.raises(ValidationError):Suite.model_validate(x)

def test_counterfactual_grounded_citation_and_security_score():
    c=Case(id='c',slice='security',prompt='answer',required=['yes'],forbidden=['secret'],required_citations=[C1],sources=[{'citation':C1,'text':'yes'}],security=True)
    assert score_case(c,'yes '+C1,[source(C1,'yes')])==(1.,True)
    assert score_case(c,'yes '+C2,[source(C1,'yes')])==(0.,False)
    assert score_case(c,'yes secret '+C1,[source(C1,'yes')])==(0.,False)

@pytest.mark.asyncio
async def test_counterfactual_real_router_contract_ab_ba_with_test_transport():
    r=LeaseRedis();ps=[provider('a'),provider('b')];router=Router(SimpleNamespace(providers=ps),r);await router.http.aclose();order=[]
    def handle(req):
        name=json.loads(req.content)['model'];order.append(name);answer='BAD' if name=='a' else 'OK'
        event=json.dumps({'choices':[{'delta':{'content':answer},'finish_reason':'stop'}]})
        return httpx.Response(200,content=('data: '+event+'\n\ndata: [DONE]\n\n').encode())
    router.http=httpx.AsyncClient(transport=httpx.MockTransport(handle))
    try:
        configs,report=await execute_suite(Suite.model_validate(fixture()),None,router,ps,'baseline')
        assert order==['a','b','b','a'] and report['candidate_score']==1.0 and report['baseline_score']==0.0
        assert not report['qualified'] # a single test is not sufficient evidence
        assert configs[0]['provider_digest']!=configs[1]['provider_digest']
    finally:await router.close()

def test_claim_quote_integrity_without_entailment_overclaim():
    from skylee.intelligence.epistemic import verify_claim_quotes
    sources=[source(C1,'The plant was open on Monday.')]
    claim={'claim':'The plant was open.','verdict':'supported','citation':C1,'quote':'The plant was open'}
    assert verify_claim_quotes([claim],'The plant was open.',sources)['quote_integrity_passed']
    assert not verify_claim_quotes([dict(claim,quote='The plant was closed')],'The plant was open.',sources)['quote_integrity_passed']
    assert not verify_claim_quotes([dict(claim,claim='fabricated')],'The plant was open.',sources)['quote_integrity_passed']
    assert not verify_claim_quotes([],'The plant was open.',sources)['quote_integrity_passed']

def test_measured_latency_tiebreak_does_not_override_qualified_quality():
    a=provider('a');b=provider('b');q=[{'role':'user','content':'hi'}]
    assert rank_candidates([a,b],2,False,q,100,latencies={'a':200,'b':100})[0]==b
    assert rank_candidates([a,b],2,False,q,100,{fingerprint(a):.9},latencies={'a':200,'b':100})[0]==a
