import json,sys
from pathlib import Path
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from skylee.intelligence.qualification_runtime import QualificationCircuit,canonical,digest
from skylee.intelligence.assurance_panel import verify_panel,allocate_measured
from skylee.intelligence.scheduler import fingerprint
from skylee.config import Provider
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from axiom_custody import sign_policy
from axiom_activate_policy import activation

@pytest.mark.asyncio
async def test_shared_anchor_restart_and_revocation(tmp_path):
    key=Ed25519PrivateKey.generate(); pub=key.public_key().public_bytes_raw(); p=Provider(name='a',kind='local',base_url='http://ollama:11434/v1',model='a',tier=1)
    path=tmp_path/'p'; statement=dict(version=1,revision=1,issued_at=100,expires_at=200,eligible=[fingerprint(p)])
    def write(s):path.write_text(json.dumps(sign_policy(s,key.private_bytes_raw())))
    write(statement); k,r,v=activation(path.read_bytes(),pub,150)
    class Redis:
        value=v
        async def get(self,key):assert key==k;return self.value
    redis=Redis()
    def circuit():
        c=QualificationCircuit(path,pub.hex(),lambda:150);c.shared=True;return c
    assert await circuit().permits(p,redis)
    write(statement|{'revision':2});_,_,redis.value=activation(path.read_bytes(),pub,150)
    assert await circuit().permits(p,redis)
    write(statement);assert not await circuit().permits(p,redis)
    redis.value=None;assert not await circuit().permits(p,redis)

@pytest.mark.asyncio
async def test_shared_unavailable(tmp_path):
    key=Ed25519PrivateKey.generate(); p=Provider(name='a',kind='local',base_url='http://ollama:11434/v1',model='a',tier=1); path=tmp_path/'p'
    path.write_text(json.dumps(sign_policy(dict(version=1,revision=1,issued_at=100,expires_at=200,eligible=[fingerprint(p)]),key.private_bytes_raw())))
    c=QualificationCircuit(path,key.public_key().public_bytes_raw().hex(),lambda:150);c.shared=True
    class Redis:
        async def get(self,k):raise OSError('down')
    assert not await c.permits(p,Redis())

def panel():
    keys={r:Ed25519PrivateKey.generate() for r in ('a','b')}; pub={r:k.public_key().public_bytes_raw() for r,k in keys.items()}; claim='Revenue is 5'; evidence={'s':'Revenue is 5'}
    def receipt(r,label='supported',**changes):
        s=dict(version=1,reviewer=r,author='owner',claim_sha256=digest(claim),evidence_sha256=digest(evidence),label=label,citation='s',quote='Revenue is 5',issued_at=100,expires_at=200)|changes
        return dict(statement=s,signature=keys[r].sign(canonical(s)).hex())
    def verify(rs,**kwargs):return verify_panel(claim,evidence,rs,pub,author='owner',now=150,**kwargs)
    return receipt,verify

def test_panel_unanimity():
    r,v=panel();assert v([r('a'),r('b')])['state']=='supported_by_panel';assert v([r('a')])['state']=='unverified';assert v([r('a'),r('b','contradicted')])['state']=='contested'

@pytest.mark.parametrize('changes',[{'quote':'fake'},{'claim_sha256':'0'*64},{'expires_at':150},{'author':'different'},{'evidence_sha256':'0'*64}])
def test_panel_bindings(changes):
    r,v=panel()
    with pytest.raises(ValueError):v([r('a'),r('b',**changes)])

def test_panel_duplicates():
    r,v=panel()
    with pytest.raises(ValueError):v([r('a'),r('a')])

def test_allocation():
    def c(id,cost,d,errors=0):return dict(id=id,cost=cost,paired_deltas=[d]*100,critical_errors=errors)
    data=[c('a',5,.9),c('b',3,.7),c('c',2,.7),c('d',1,1,1)]
    result=allocate_measured(data,5);assert result['selected']==['b','c'] and result['spent']==5
    assert allocate_measured([c('a',1,0)],10)['selected']==[]

def test_allocation_invalid():
    with pytest.raises(ValueError):allocate_measured([dict(id='a',cost=1,paired_deltas=[float('nan')],critical_errors=0)],2)

def test_blind_custody_and_missing():
    from axiom_blind_eval import split,score
    cases=[dict(id='1',group='g',prompt='Question one',expected='supported'),dict(id='2',group='g',prompt='Question two',expected='unknown')]; key=b'x'*32
    public,sealed=split(cases,key); assert 'expected' not in json.dumps(public) and 'group' not in json.dumps(public)
    result=score(public,sealed,key,[dict(id='1',label='supported')]);assert result['correct']==1 and result['missing']==1 and result['passing_groups']==0
    with pytest.raises(ValueError):score(public|{'extra':1},sealed,key,[])
    with pytest.raises(ValueError):score(public,sealed,key,[dict(id='1',label='supported')]*2)

def test_blind_duplicate():
    from axiom_blind_eval import split
    case=dict(id='1',group='g',prompt='Question',expected='unknown')
    with pytest.raises(ValueError):split([case,case|{'id':'2'}],b'x'*32)

def test_freshness_prior_preserves_conflicts_and_unknown_dates(monkeypatch):
    from skylee.intelligence.retrieval import apply_upload_freshness,freshness_half_life
    rows=[dict(parent_id=x,citation=x,score=5-i,rrf=0,conflict_evidence=x=='b') for i,x in enumerate('abc')]
    result=apply_upload_freshness(rows,{'a':0,'b':0},86400*100,10)
    by={x['parent_id']:x for x in result}
    assert by['a']['upload_freshness_weight']==.5 and by['b']['upload_freshness_weight']==1 and by['c']['upload_freshness_weight']==1
    assert by['a']['original_cross_encoder_score']==5 and rows[0]['score']==5
    monkeypatch.setenv('SKYLEE_UPLOAD_FRESHNESS_DAYS','nan')
    with pytest.raises(ValueError):freshness_half_life()
    monkeypatch.setenv('SKYLEE_UPLOAD_FRESHNESS_DAYS','');assert freshness_half_life() is None

@pytest.mark.asyncio
async def test_router_interrupts_on_revocation(tmp_path):
    from types import SimpleNamespace
    import httpx
    from skylee.router import Router, Run, Interrupted
    from test_core import event, EphemeralRedis
    key=Ed25519PrivateKey.generate(); pub=key.public_key().public_bytes_raw(); p=Provider(name='a',kind='local',base_url='http://ollama:11434/v1',model='a',tier=1)
    path=tmp_path/'policy'; s=dict(version=1,revision=1,issued_at=100,expires_at=200,eligible=[fingerprint(p)])
    path.write_text(json.dumps(sign_policy(s,key.private_bytes_raw()))); k,_,anchor=activation(path.read_bytes(),pub,150)
    class Redis(EphemeralRedis):
        value=anchor
        async def get(self,key):return self.value if key==k else None
        async def zrem(self,*args):return 1
    redis=Redis();r=Router(SimpleNamespace(providers=[p]),redis);c=QualificationCircuit(path,pub.hex(),lambda:150);c.shared=True;r.qualification_circuit=c
    await r.http.aclose();r.http=httpx.AsyncClient(transport=httpx.MockTransport(lambda req:httpx.Response(200,content=event('first')+event('second')+b'data: [DONE]\n\n')))
    out=[]
    try:
        with pytest.raises(Interrupted):
            async for text in r.stream([{'role':'user','content':'hi'}],1,False,64,Run()):
                out.append(text);redis.value=None
        assert out==['first']
    finally:await r.close()
