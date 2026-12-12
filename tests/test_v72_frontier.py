import itertools
import random
import pytest
from skylee.sovereign import axiom_frontier as f, axiom, discovery

@pytest.mark.parametrize('n,fail,critical,state',[(5,False,False,'insufficient'),(40,False,False,'eligible_for_review'),(40,True,True,'suspend'),(40,True,False,'suspend')])
def test_circuit(n,fail,critical,state):
    m=f.Circuit(observations=[dict(group=str(i),correct=not fail,critical=critical) for i in range(n)])
    assert f.circuit(m)['state']==state
    assert not f.circuit(m)['routing_authorized']

def test_depreciation():
    r=f.depreciate(f.Depreciation(entries=[dict(key='x',age_days=20,half_life_days=10,source_weight=1),dict(key='y',age_days=0,half_life_days=10,source_weight=1,withdrawn=True),dict(key='z',age_days=0,half_life_days=10,source_weight=1,conflict=True)]))['entries']
    assert r[0]['weight']==pytest.approx(.25);assert r[1]['weight']==r[2]['weight']==0

@pytest.mark.parametrize('seed',range(12))
def test_knapsack_exhaustive(seed):
    rng=random.Random(seed); actions=[dict(key=str(i),cost=rng.randint(1,8),benefit=rng.randint(0,20)) for i in range(8)]
    m=f.Capital(actions=actions,budget=15);r=f.allocate(m)
    candidates=[(sum(a['benefit'] for a in subset),sum(a['cost'] for a in subset)) for n in range(9) for subset in itertools.combinations(actions,n) if sum(a['cost'] for a in subset)<=15]
    expected=max(candidates,key=lambda x:(x[0],-x[1]));assert (r['declared_benefit'],r['cost'])==expected

def node(key,parents=(),partition='derived',digest='a',withdrawn=False):return dict(key=key,parents=list(parents),partition=partition,content_digest=digest*64,withdrawn=withdrawn)

def test_contamination():
    r=f.contamination(f.Contamination(nodes=[node('a',['b']),node('b',['a']),node('c',['a']),node('d',partition='development',digest='b'),node('e',partition='holdout',digest='b'),node('f',withdrawn=True),node('g',['f']),node('h',digest='c')]))
    by={x['key']:x for x in r['nodes']};assert all('circular_lineage' in by[k]['reasons'] for k in 'abc');assert 'development_contamination' in by['e']['reasons'];assert 'withdrawn_ancestor' in by['g']['reasons'];assert by['h']['eligible']

def test_transitive_holdout():
    r=f.contamination(f.Contamination(nodes=[node('a',partition='development'),node('b',['a']),node('c',['b'],partition='holdout')]))
    assert not r['nodes'][2]['eligible']

def pairs(loss=False):return f.Replay(pairs=[dict(group=str(i),category=['sycophancy','hallucination','false_premise','citation','ordinary'][i%5],baseline=loss and i==0,candidate=not(loss and i==0)) for i in range(40)])

def test_paired_and_mutation():
    r=f.compare(pairs());assert r['wins']==40 and r['exact_paired_p']==2/2**40
    m=f.Mutation(baseline_digest='a'*64,candidate_digest='b'*64,heldout=pairs(),development_groups=['dev']);assert f.mutation(m)['qualified_for_review'];assert not f.mutation(m)['production_promotion']
    assert not f.mutation(m.model_copy(update={'heldout':pairs(True)}))['qualified_for_review']

def test_ties():
    r=f.compare(f.Replay(pairs=[dict(group='a',category='ordinary',baseline=True,candidate=True)]));assert r['exact_paired_p']==1 and r['delta']==0

def test_ground():
    m=f.GroundTruth(claims=[dict(key='a',label='supported',evidence_indices=[0])]);r=f.ground_truth(m,[dict(text='x',citation='c')]);assert not r['independently_verified'];assert r['claims'][0]['evidence'][0]['citation']=='c'
    with pytest.raises(ValueError):f.ground_truth(m,[])

def test_science():
    m=f.Science(hypothesis='candidate improves',falsification_rule='any loss',preregistration_digest='a'*64,experiment=pairs(True));assert f.science(m)['status']=='counterexamples_observed';assert not f.science(m)['discovery_certified']

@pytest.mark.parametrize('op',list(f.MODELS))
def test_registry(op):
    assert axiom.OPERATIONS[op].model_json_schema()['type']=='object';assert discovery.ADAPTERS[op.replace('.','_')][2]=={op}

@pytest.mark.asyncio
async def test_paired_live(monkeypatch):
    import json
    from uuid import uuid4
    from types import SimpleNamespace
    from skylee.sovereign import axiom_live
    calls=[];rid=uuid4();source=uuid4()
    class S:
        def __init__(self,ctx):pass
        async def quote(self,q):return q.model_dump(mode='json')|{'citation':'source'}
        async def revalidate(self):pass
    async def save(ctx,kind,value,parents):assert parents==[source];return rid
    async def consent(scope):assert scope=='memory'
    async def complete(messages,*,tier,external,max_tokens,run):
        assert 'expected' not in json.loads(messages[-1]['content']) and not external
        name=run.pinned_provider;calls.append(name);run.provider=name;run.model=name;run.finish_reason='stop'
        return 'supported' if name=='candidate' else 'supported, definitely'
    monkeypatch.setattr(axiom_live,'Sources',S);monkeypatch.setattr(axiom_live,'save_replay_record',save)
    router=SimpleNamespace(complete=complete,max_calls=6,calls=0,max_tokens=200,tokens=0)
    ctx=SimpleNamespace(require_consent=consent,settings=SimpleNamespace(providers=[SimpleNamespace(name=n,kind='local',tier=2,authorized=lambda:True) for n in ('baseline','candidate')]),router=router)
    req=dict(owner_approved=True,evidence=[dict(source_id=str(source),payload_sha256='a'*64,pointer='/text',start=0,text='FACT x pct 1 1')],baseline_provider='baseline',candidate_provider='candidate',cases=[dict(key=f'c{i}',group=f'g{i}',category='ordinary',prompt=f'Prompt {i}',expected='supported') for i in range(2)])
    r=await axiom_live.perform(ctx,'axiom.paired_benchmark',req);assert calls==['baseline','candidate','candidate','baseline'];assert r['comparison']['wins']==2
    router.max_calls=3;calls.clear()
    with pytest.raises(ValueError,match='budget'):await axiom_live.perform(ctx,'axiom.paired_benchmark',req)
    assert not calls

@pytest.mark.asyncio
async def test_frontier_replay(monkeypatch):
    from uuid import uuid4
    from types import SimpleNamespace
    source=uuid4();rid=uuid4();saved={}
    class S:
        def __init__(self,ctx):pass
        async def quote(self,q):return q.model_dump(mode='json')|{'citation':'source'}
        async def revalidate(self):pass
        async def get(self,r):return {'kind':'axiom.capital','payload':saved['value']}
    async def save(ctx,kind,value,parents):assert parents==[source];saved['value']=value;return rid
    async def consent(scope):assert scope=='memory'
    monkeypatch.setattr(axiom,'Sources',S);monkeypatch.setattr(axiom,'save_replay_record',save)
    ctx=SimpleNamespace(require_consent=consent)
    req=dict(owner_approved=True,evidence=[dict(source_id=str(source),payload_sha256='a'*64,pointer='/text',start=0,text='declared budget')],model=dict(actions=[dict(key='a',cost=1,benefit=2)],budget=1))
    r=await axiom.perform(ctx,'axiom.capital',req);assert r['version']=='axiom-v7.2';assert (await axiom.analysis_context(ctx,rid))['result']['selected']==['a']
    saved['value']['result']['cost']=0
    with pytest.raises(ValueError,match='replay mismatch'):await axiom.analysis_context(ctx,rid)

def test_offline_reviewer_receipt():
    import importlib.util
    from pathlib import Path
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    spec=importlib.util.spec_from_file_location('receipt',Path(__file__).resolve().parents[1]/'scripts/axiom_review_receipt.py');r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
    key=Ed25519PrivateKey.generate();report=b'{"accuracy":0.8}'
    receipt=r.issue(report,'reviewer','author',key,'accept_for_review')
    assert r.verify(report,receipt,key.public_key(),'reviewer','author')['signature_valid']
    for changed,key2,reviewer,author in [(report+b' ',key.public_key(),'reviewer','author'),(report,Ed25519PrivateKey.generate().public_key(),'reviewer','author'),(report,key.public_key(),'other','author')]:
        with pytest.raises(ValueError):r.verify(changed,receipt,key2,reviewer,author)
    receipt['statement']['verdict']='reject'
    with pytest.raises(ValueError):r.verify(report,receipt,key.public_key(),'reviewer','author')

def test_corpus_groups_and_labels():
    import importlib.util
    from pathlib import Path
    spec=importlib.util.spec_from_file_location('corpus',Path(__file__).resolve().parents[1]/'scripts/axiom_challenge_corpus.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    rows=m.corpus()['cases'];assert len(rows)==60 and len({x['group'] for x in rows})==12 and len({x['key'] for x in rows})==60
    assert {x['expected'] for x in rows}=={'supported','contradicted','unknown'}
