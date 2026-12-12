import copy
import pytest
from skylee.sovereign import axiom_institution as i, axiom, discovery

B=[{'text':'FACT margin pct 24 26','citation':'source'}]
C={'claims':[{'key':'a','statement':'margin range','fact_key':'margin','unit':'pct','lower':'24','upper':'26'}]}
K={'assertions':[{'key':'a','statement':B[0]['text'],'evidence_indices':[0],'status':'observed'}]}
L={'nodes':[{'key':'s','parents':[],'partition':'source','content_digest':'a'*64}]}

def composite():
    return dict(knowledge=K,claim_model=C,chronology={'facts':[dict(key='a',value='x',valid_from=0,valid_until=10,observed_at=1)],'effective_at':2,'known_at':2},decision={'actions':['a'],'outcomes':[{'probability':10000,'utilities':[1]}],'observation_cost':0},architecture={'stages':[{'key':'a','parents':[],'cost':1}],'required':['a'],'budget':1},lineage=L)

@pytest.mark.parametrize('op',i.MODELS)
def test_registration(op):
    assert axiom.OPERATIONS[op].model_json_schema()['type']=='object'
    assert discovery.ADAPTERS[op.replace('.','_')][2]=={op}

@pytest.mark.parametrize('fault',[None,'claim','time','lineage','budget'])
def test_composition(fault):
    d=copy.deepcopy(composite())
    if fault=='claim':d['claim_model']['claims'][0]['lower']='30';d['claim_model']['claims'][0]['upper']='40'
    if fault=='time':d['chronology']['known_at']=0
    if fault=='lineage':d['lineage']['nodes'][0]['withdrawn']=True
    if fault=='budget':d['architecture']['stages'][0]['cost']=2
    r=i.singularity(i.Singularity(**d),B)
    assert ('decision' in r['stages'])==(fault is None)
    assert len(r['stage_digests'])==len(r['stages'])
    assert not r['production_authority']

def judgments():return [dict(reviewer=x,claim_key='a',label='supported',evidence_index=0,quote='24 26') for x in ('a','b')]
@pytest.mark.parametrize('mode,expected',[('normal','supported_under_encoding'),('missing','unverified'),('contrary','contested'),('unknown','unverified')])
def test_veritas(mode,expected):
    j=judgments()
    if mode=='missing':j.pop()
    if mode=='contrary':j[0]['label']='contradicted'
    if mode=='unknown':j[0]['label']='unknown'
    assert i.veritas(i.Veritas(claim_model=C,judgments=j),B)['claims'][0]['state']==expected
@pytest.mark.parametrize('bad',[{'quote':'invented'},{'reviewer':'b'},{'evidence_index':4},{'claim_key':'unknown'}])
def test_veritas_reject(bad):
    j=judgments();j[0].update(bad)
    with pytest.raises(ValueError):i.veritas(i.Veritas(claim_model=C,judgments=j),B)

def pairs(n=30):
    cats=['sycophancy','hallucination','false_premise','citation','ordinary']
    return [{'group':f'g{x}','category':cats[x%5],'baseline':False,'candidate':True,'critical':True} for x in range(n)]
def mutation():return {'baseline_digest':'a'*64,'candidate_digest':'b'*64,'heldout':{'pairs':pairs()},'development_groups':['fail']}
def test_ouroboros():
    m=i.Ouroboros(mutation=mutation(),failure_groups=['fail'],frozen_corpus_sha256='c'*64)
    assert i.ouroboros(m)['next_state']=='independent_review'
    m.failure_groups=['g0']
    with pytest.raises(ValueError):i.ouroboros(m)

def stage(key,parents=(),n=100,critical=False):return dict(key=key,parents=list(parents),observations=[dict(group=f'g{x}',delta_bps=10000,cost=2,critical_error=critical) for x in range(n)])
@pytest.mark.parametrize('budget,critical,expected',[(4,False,['a','b']),(2,False,['a']),(4,True,['a'])])
def test_hyperion(budget,critical,expected):
    r=i.hyperion(i.Hyperion(stages=[stage('a'),stage('b',['a'],critical=critical)],mandatory=['a'],budget=budget))
    assert r['plan']['selected']==expected

def test_hyperion_fails_closed():
    r=i.hyperion(i.Hyperion(stages=[stage('a',n=2),stage('b',['a'])],mandatory=['b'],budget=4))
    assert r['plan'] is None and r['excluded']==['a','b']
    s=stage('a');s['observations'][1]['group']='g0'
    with pytest.raises(ValueError):i.hyperion(i.Hyperion(stages=[s],mandatory=['a'],budget=4))

@pytest.mark.parametrize('bad',[False,True])
def test_archimedes(bad):
    r=i.archimedes(i.Archimedes(development=[dict(x=x,y=x*x) for x in range(4)],holdout=[dict(x=4,y=16)],replication=[dict(x=5,y=24 if bad else 25)]))
    assert r['degree']==2 and r['state']==('falsified' if bad else 'not_falsified')
    assert not r['proof_of_truth']
def test_archimedes_split():
    with pytest.raises(ValueError):i.archimedes(i.Archimedes(development=[dict(x=0,y=0),dict(x=1,y=1)],holdout=[dict(x=0,y=0)],replication=[dict(x=2,y=2)]))

def test_pantheon():
    t=dict(fingerprint='a'*64,domain='engineering',comparison={'pairs':pairs()},cost=1)
    r=i.pantheon(i.Pantheon(baseline_fingerprint='c'*64,domain='engineering',trials=[t,t|{'fingerprint':'b'*64,'cost':2}],max_cost=2));assert r['preferred_candidate']=='a'*64 and not r['routing_authorized']
    b=copy.deepcopy(t);b['fingerprint']='b'*64;b['comparison']['pairs'][0]['baseline']=True
    with pytest.raises(ValueError):i.pantheon(i.Pantheon(baseline_fingerprint='c'*64,domain='engineering',trials=[t,b],max_cost=2))

def test_obsidian():
    r=i.obsidian(i.Obsidian(lineage=L,assertions=K,claims=C),B);assert r['passed']
    l=copy.deepcopy(L);l['nodes'][0]['withdrawn']=True
    assert not i.obsidian(i.Obsidian(lineage=l,assertions=K,claims=C),B)['passed']

def test_eternity():
    manifest={'baseline':[{'path':'a','sha256':'a'*64}],'restored':[{'path':'a','sha256':'a'*64}]}
    rows=[dict(kind=k,manifest=manifest,snapshot_at=10,verified_at=30) for k in ('database','objects','keys','configuration')]
    r=i.eternity(i.Eternity(units=rows,incident_at=20,rpo_seconds=10,rto_seconds=10));assert r['declared_targets_met'] and not r['actual_restore_verified']
    r=i.eternity(i.Eternity(units=rows[:3],incident_at=20,rpo_seconds=10,rto_seconds=10));assert not r['declared_targets_met'] and r['missing']==['configuration']
    assert not i.eternity(i.Eternity(units=rows,incident_at=20,rpo_seconds=9,rto_seconds=10))['declared_targets_met']

@pytest.mark.asyncio
async def test_composite_replay(monkeypatch):
    from uuid import uuid4
    from types import SimpleNamespace
    source=uuid4();rid=uuid4();saved={}
    class S:
        def __init__(self,ctx):pass
        async def quote(self,q):return q.model_dump(mode='json')|{'citation':'source'}
        async def revalidate(self):pass
        async def get(self,r):return {'kind':'axiom.singularity','payload':saved['value']}
    async def save(ctx,kind,value,parents):assert parents==[source];saved['value']=copy.deepcopy(value);return rid
    async def consent(scope):assert scope=='memory'
    monkeypatch.setattr(axiom,'Sources',S);monkeypatch.setattr(axiom,'save_replay_record',save)
    req=dict(owner_approved=True,evidence=[dict(source_id=str(source),payload_sha256='a'*64,pointer='/text',start=0,text=B[0]['text'])],model=composite())
    ctx=SimpleNamespace(require_consent=consent)
    assert (await axiom.perform(ctx,'axiom.singularity',req))['version']=='axiom-v7.6'
    assert (await axiom.analysis_context(ctx,rid))['verification']['deterministic_replay_matches']
    saved['value']['result']['state']='tampered'
    with pytest.raises(ValueError,match='replay mismatch'):await axiom.analysis_context(ctx,rid)

@pytest.mark.parametrize('text,valid',[
    ('{"label":"supported","evidence_index":0,"quote":"24 26"}',True),
    ('{"label":"supported","evidence_index":0,"quote":"made up"}',False),
    ('{"label":"supported","evidence_index":0,"quote":" "}',False),
    ('{"label":"unknown"}',True),
    ('{"label":"unknown","evidence_index":0,"quote":"24"}',False),
    ('{"label":"supported","label":"unknown"}',False),
    ('{"label":"supported","evidence_index":true,"quote":"24"}',False),
])
def test_veritas_parser(text,valid):
    from skylee.sovereign.axiom_live import parse_veritas
    if valid:assert parse_veritas(text,B)['label'] in ('supported','unknown')
    else:
        with pytest.raises(ValueError):parse_veritas(text,B)

@pytest.mark.asyncio
@pytest.mark.parametrize('second,expected', [('supported','panel_support'),('contradicted','contested'),('invalid','unverified')])
async def test_live_veritas(second,expected):
    from skylee.sovereign.axiom_live import run_veritas,LiveVeritas
    from types import SimpleNamespace as S
    from uuid import uuid4
    import json
    names=['one','two']; calls=[]
    class Router:
        max_calls=2;calls=0;max_tokens=512;tokens=0
        async def complete(self,messages,**kw):
            assert kw['external'] is False and kw['tier']==2
            run=kw['run'];calls.append(run.pinned_provider);run.provider=run.pinned_provider;run.model='local';run.finish_reason='stop'
            label='supported' if run.provider=='one' else second
            return json.dumps(dict(label=label,evidence_index=0,quote='24 26'))
    ctx=S(settings=S(providers=[S(name=n,kind='local',authorized=lambda:True,tier=2) for n in names]),router=Router())
    req=LiveVeritas(claim='margin 24 to 26',providers=names,owner_approved=True,evidence=[dict(source_id=str(uuid4()),payload_sha256='a'*64,pointer='/text',start=0,text=B[0]['text'])])
    assert (await run_veritas(ctx,req,B))['state']==expected and calls==names
    ctx.router.max_calls=1
    with pytest.raises(ValueError,match='budget'):await run_veritas(ctx,req,B)

def test_actual_recovery_components(tmp_path):
    import sys
    from pathlib import Path
    from hashlib import sha256
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
    from eternity_verify import verify_components,KINDS
    m={}
    for k in KINDS:
        (tmp_path/k).mkdir();(tmp_path/k/'file').write_bytes(k.encode());m[k]=[dict(path='file',sha256=sha256(k.encode()).hexdigest())]
    assert verify_components(tmp_path,m)['all_expected_bytes_verified']
    (tmp_path/'keys'/'file').write_bytes(b'wrong')
    assert not verify_components(tmp_path,m)['all_expected_bytes_verified']
    (tmp_path/'keys'/'file').unlink();(tmp_path/'keys'/'file').symlink_to('/etc/passwd')
    assert not verify_components(tmp_path,m)['all_expected_bytes_verified']
    with pytest.raises(ValueError):verify_components(tmp_path,{})
