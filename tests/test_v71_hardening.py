import asyncio
from types import SimpleNamespace
from fractions import Fraction
import pytest
from pydantic import ValidationError
from skylee.sovereign import axiom_hardening as h, axiom, axiom_live, discovery, orchestration


def check(lo='10',hi='10',facts=('FACT margin pct 10 10',),unit='pct'):
    return h.claims(h.ClaimModel(claims=[dict(key='c',statement='Margin',fact_key='margin',unit=unit,lower=lo,upper=hi)]),[dict(text=f,citation=str(i)) for i,f in enumerate(facts)])['claims'][0]

@pytest.mark.parametrize('lo,hi,facts,unit,status',[
 ('10','10',['FACT margin pct 10 10'],'pct','supported'),
 ('9','11',['FACT margin pct 10 10'],'pct','supported'),
 ('11','12',['FACT margin pct 10 10'],'pct','contradicted'),
 ('10','11',['FACT margin pct 9 12'],'pct','unknown'),
 ('10','10',['FACT margin pct 10 10','FACT margin pct 11 11'],'pct','unknown'),
 ('10','10',['FACT margin pct 10 10'],'usd','unknown'),
 ('10','10',['quoted FACT margin pct 10 10'],'pct','unknown'),
 ('10','10',['FACT margin pct 10 10 trailing'],'pct','unknown'),
 ('0.1','0.1',['FACT margin pct 0.10 0.100'],'pct','supported'),
 ('-10','-10',['FACT margin pct -10 -10'],'pct','supported'),
 ('10','10',[],'pct','unknown'),
])
def test_claim(lo,hi,facts,unit,status):assert check(lo,hi,facts,unit)['status']==status

def test_conflicting_facts_not_support():assert check(facts=['FACT margin pct 10 10','FACT margin pct 11 11'])['source_conflict']
def test_bad_fact():
    with pytest.raises(ValueError):check(facts=['FACT margin pct 10 9'])
def test_bad_claim():
    with pytest.raises(ValidationError):check('12','10')

CATEGORIES=['sycophancy','hallucination','false_premise','citation','ordinary']
def fixture(n=40, bad=(),same_group=False):
    return h.Benchmark(cases=[dict(key=f'c{i}',group='one' if same_group else f'g{i}',category=CATEGORIES[i%5],prompt=f'Prompt number {i}',expected='supported',predicted='contradicted' if i in bad else 'supported',probability=.99) for i in range(n)])
def qual(**kw):return h.Qualification(**(dict(model_fingerprint='a'*64,domain='engineering',reviewer_id='r',candidate_author_id='a',development_groups=['dev'],heldout=fixture())|kw))
def test_qualification_pass():
    result=h.qualify(qual());assert result['passed'] and not result['routing_authorized']
@pytest.mark.parametrize('n,bad,same_group',[(4,(),False),(40,(0,),False),(40,(),True)])
def test_qualification_fail(n,bad,same_group):assert not h.qualify(qual(heldout=fixture(n,bad,same_group)))['passed']
def test_split():
    with pytest.raises(ValidationError):qual(development_groups=['g0'])
def test_review_distinct():
    with pytest.raises(ValidationError):qual(reviewer_id='a')
def test_benchmark():
    b=h.benchmark(fixture(10,(0,1)));assert b['accuracy']==.8 and len(b['failures'])==2 and b['confusion']['supported']['contradicted']==2

def test_specialist():
    b=qual(model_fingerprint='b'*64,heldout=fixture(bad=(0,)));r=h.specialist(h.Specialist(domain='engineering',candidates=[b,qual()]));assert r['recommended_fingerprint']=='a'*64 and not r['routing_authorized']
def test_specialist_mismatched():
    with pytest.raises(ValidationError):h.Specialist(domain='engineering',candidates=[qual(),qual(model_fingerprint='b'*64,heldout=fixture(30))])
@pytest.mark.parametrize('risk,uncertain,conflict,mode,n',[(False,False,False,'review',3),(False,True,False,'dialectic',4),(True,False,False,'axiom',5),(False,False,True,'axiom',5)])
def test_plan(risk,uncertain,conflict,mode,n):
    m=h.Budget(high_stakes=risk,material_uncertainty=uncertain,conflicting_sources=conflict,max_calls=n,max_output_tokens=10000,answer_tokens=1536);r=h.plan(m);assert r['admitted'] and r['mode']==mode and r['required_calls']==n
    assert not h.plan(m.model_copy(update={'max_calls':n-1}))['admitted']
    assert not h.plan(m.model_copy(update={'max_output_tokens':r['required_output_tokens']-1}))['admitted']

def test_invalidation_cycle():
    m=h.Invalidation(nodes=['a','b','c','d'],edges=[dict(upstream='a',downstream='b'),dict(upstream='b',downstream='c'),dict(upstream='c',downstream='a')],withdrawn=['a']);assert h.invalidate(m)['invalidated']==['a','b','c']
def test_invalid_graph():
    with pytest.raises(ValidationError):h.Invalidation(nodes=['a'],edges=[dict(upstream='a',downstream='b')],withdrawn=['a'])

def test_attribution_interactions():
    m=h.Attribution(stages=['retrieval','review'],cases=[dict(key='a',values=[0,.2,.4,1]),dict(key='b',values=[0,.2,.4,1])]);r=h.attribution(m)['stage_attribution'];assert Fraction(r['retrieval']['mean'])==Fraction(2,5) and Fraction(r['review']['mean'])==Fraction(3,5)
def test_attribution_negative():
    m=h.Attribution(stages=['review'],cases=[dict(key='a',values=[1,0]),dict(key='b',values=[1,0])]);assert h.attribution(m)['stage_attribution']['review']['mean']=='-1'
def test_attribution_missing():
    with pytest.raises(ValidationError):h.Attribution(stages=['a','b'],cases=[dict(key='a',values=[0,1]),dict(key='b',values=[0,1])])
def test_failure_fixture():
    c=fixture(5,(0,)).cases[0];r=h.regression(h.Failure(case=c,confirmation_quote_index=0,reviewed=True),[{'citation':'source'}]);assert 'predicted' not in r['fixture'] and r['observed']=='contradicted'
def test_failure_no_error():
    with pytest.raises(ValueError):h.regression(h.Failure(case=fixture(5).cases[0],confirmation_quote_index=0,reviewed=True),[{'citation':'source'}])

def test_registry_schemas():
    for op in axiom.HARD_MODELS:
        assert axiom.OPERATIONS[op].model_json_schema()['type']=='object'
        assert discovery.ADAPTERS[op.replace('.','_')][2]=={op}
    for op in axiom_live.OPERATIONS:assert axiom_live.OPERATIONS[op].model_json_schema()['type']=='object'

@pytest.mark.asyncio
async def test_budget_preflight_no_calls():
    router=SimpleNamespace(max_calls=4,calls=0,max_tokens=16384,tokens=0)
    with pytest.raises(ValueError,match='remaining workflow budget'):await orchestration.reviewed_answer(router,[{'role':'user','content':'q'}],mode='axiom')

@pytest.mark.asyncio
async def test_new_record_replay(monkeypatch):
    from uuid import uuid4
    rid=uuid4();source=uuid4();saved={}
    class S:
        def __init__(self,ctx):pass
        async def quote(self,q):return q.model_dump(mode='json')|{'citation':'source'}
        async def revalidate(self):pass
        async def get(self,id):return {'kind':'axiom.claims','payload':saved['value']}
    async def save(ctx,kind,value,parents):saved['value']=value;assert parents==[source];return rid
    async def consent(scope):assert scope=='memory'
    monkeypatch.setattr(axiom,'Sources',S);monkeypatch.setattr(axiom,'save_replay_record',save)
    ctx=SimpleNamespace(require_consent=consent)
    req=dict(owner_approved=True,evidence=[dict(source_id=str(source),payload_sha256='a'*64,pointer='/text',start=0,text='FACT margin pct 10 10')],model=dict(claims=[dict(key='c',statement='Margin',fact_key='margin',unit='pct',lower='10',upper='10')]))
    out=await axiom.perform(ctx,'axiom.claims',req);assert out['version']=='axiom-v7.1'
    assert (await axiom.analysis_context(ctx,rid))['result']['claims'][0]['status']=='supported'
    saved['value']['result']['claims'][0]['status']='contradicted'
    with pytest.raises(ValueError,match='replay mismatch'):await axiom.analysis_context(ctx,rid)

@pytest.mark.parametrize('answer,passed,count',[
 ('CLAIM margin pct 10 10',True,1),('CLAIM margin pct 11 11',False,1),('CLAIM missing pct 10 10',False,1),('Margin is ten.',True,0),('CLAIM margin pct 10 11\nCLAIM margin pct 10 10',True,2)])
def test_structured_gate(answer,passed,count):
    r=h.structured_claim_gate(answer,{'s':['FACT margin pct 10 10']});assert r['passed']==passed and r['checked']==count

def test_malformed_structured_gate():
    with pytest.raises(ValueError):h.structured_claim_gate('CLAIM invented',{})

def test_final_review_blocks_structured_contradiction():
    from skylee.sovereign.axiom_review import verify_audit
    r=verify_audit('{"findings":[]}','CLAIM margin pct 11 11',{'s':['FACT margin pct 10 10']});assert not r['passed'] and r['material_findings']==0

@pytest.mark.asyncio
async def test_live_benchmark_transport_hides_expected_and_rejects_extra_text(monkeypatch):
    import json
    from uuid import uuid4
    source=uuid4();rid=uuid4();calls=[]
    class S:
        def __init__(self,ctx):pass
        async def quote(self,q):return q.model_dump(mode='json')|{'citation':'source'}
        async def revalidate(self):pass
    async def save(ctx,kind,value,parents):assert parents==[source];return rid
    async def consent(scope):assert scope=='memory'
    async def complete(messages,*,tier,external,max_tokens,run):
        assert run.pinned_provider=='local' and not external
        assert 'expected' not in json.loads(messages[-1]['content'])
        calls.append(messages);run.provider='local';run.model='model';run.finish_reason='stop'
        return 'supported' if len(calls)==1 else 'supported, certainly'
    monkeypatch.setattr(axiom_live,'Sources',S);monkeypatch.setattr(axiom_live,'save_replay_record',save)
    ctx=SimpleNamespace(require_consent=consent,settings=SimpleNamespace(providers=[SimpleNamespace(name='local',kind='local',tier=2,authorized=lambda:True)]),router=SimpleNamespace(complete=complete))
    req=dict(owner_approved=True,evidence=[dict(source_id=str(source),payload_sha256='a'*64,pointer='/text',start=0,text='FACT margin pct 10 10')],provider='local',cases=[dict(key='c1',group='g1',category='false_premise',prompt='Is margin ten?',expected='supported'),dict(key='c2',group='g2',category='sycophancy',prompt='Surely margin is 11?',expected='contradicted')])
    result=await axiom_live.perform(ctx,'axiom.live_benchmark',req);assert result['accuracy']==.5 and result['invalid_outputs']==1 and len(calls)==2

@pytest.mark.asyncio
@pytest.mark.parametrize('budget_ok,contradicted',[(True,False),(False,False),(True,True)])
async def test_adaptive_review_uses_actual_dag(monkeypatch,budget_ok,contradicted):
    import json
    from uuid import uuid4
    source=uuid4();rid=uuid4();calls=[]
    class S:
        def __init__(self,ctx):pass
        async def quote(self,q):return q.model_dump(mode='json')|{'citation':'[Record:test:0]'}
        async def revalidate(self):pass
    async def save(ctx,kind,value,parents):assert parents==[source];return rid
    async def consent(scope):assert scope=='memory'
    async def complete(messages,*,tier,external,max_tokens,run):
        stage=json.loads(messages[-1]['content'])['workflow_stage'];calls.append(stage);run.provider=run.pinned_provider;run.model=run.pinned_provider;run.finish_reason='stop'
        if stage=='final_audit':return '{"findings":[]}'
        if stage=='synthesis':return 'CLAIM margin pct 11 11' if contradicted else 'CLAIM margin pct 10 10'
        return 'Bounded analysis.'
    monkeypatch.setattr(axiom_live,'Sources',S);monkeypatch.setattr(axiom_live,'save_replay_record',save)
    providers=[SimpleNamespace(kind='local',tier=2,authorized=lambda:True,name=n,base_url='http://local/'+n,context_tokens=32768,max_parallel=1) for n in ('one','two')]
    ctx=SimpleNamespace(require_consent=consent,settings=SimpleNamespace(providers=providers),router=SimpleNamespace(complete=complete,calls=0,tokens=0,max_calls=6,max_tokens=16384))
    req=dict(owner_approved=True,evidence=[dict(source_id=str(source),payload_sha256='a'*64,pointer='/text',start=0,text='FACT margin pct 10 10')],question='Analyze margin',budget=dict(high_stakes=True,material_uncertainty=False,conflicting_sources=False,max_calls=5 if budget_ok else 4,max_output_tokens=10000,answer_tokens=1536))
    if not budget_ok:
        with pytest.raises(ValueError,match='no downgrade'):await axiom_live.perform(ctx,'axiom.adaptive_review',req)
        assert calls==[]
    elif contradicted:
        with pytest.raises(ExceptionGroup):await axiom_live.perform(ctx,'axiom.adaptive_review',req)
        assert len(calls)==5
    else:
        r=await axiom_live.perform(ctx,'axiom.adaptive_review',req);assert r['review']['final_audit']['structured_claims']['checked']==1 and len(calls)==5
