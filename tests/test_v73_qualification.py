import sys, json
from pathlib import Path
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidTag
from skylee.config import Provider
from skylee.intelligence.qualification_runtime import QualificationCircuit, freshness_weight, tribunal
from skylee.intelligence.scheduler import fingerprint
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from axiom_custody import seal, unseal, sign_policy
from axiom_experiment import register, read, evaluate, failure_case
from check_contract_compat import check, fingerprint as contract_hash

@pytest.fixture
def policy(tmp_path):
    key=Ed25519PrivateKey.generate();p=Provider(name='a',kind='local',base_url='http://ollama:11434/v1',model='a',tier=1)
    path=tmp_path/'policy.json';state=dict(version=1,revision=1,issued_at=100,expires_at=200,eligible=[fingerprint(p)])
    def write(**changes):path.write_text(json.dumps(sign_policy(state|changes,key.private_bytes_raw())))
    write();return p,path,state,write,QualificationCircuit(path,key.public_key().public_bytes_raw().hex(),lambda:150)

def test_policy_admits_and_revokes(policy):
    p,path,state,write,c=policy;assert c.allowed(p);write(revision=2,eligible=[]);assert not c.allowed(p);write();assert not c.allowed(p)

def test_policy_same_revision_equivocation(policy):
    p,path,state,write,c=policy;assert c.allowed(p);write(eligible=[]);assert not c.allowed(p)

@pytest.mark.parametrize('changes',[{'expires_at':150},{'issued_at':151},{'expires_at':90000},{'eligible':['bad']},{'revision':True},{'version':2}])
def test_invalid_policy(policy,changes):
    p,path,state,write,c=policy;write(**changes);assert not c.allowed(p)

def test_policy_tamper(policy):
    p,path,state,write,c=policy;raw=json.loads(path.read_text());raw['statement']['eligible']=[];path.write_text(json.dumps(raw));assert not c.allowed(p)

def test_policy_revision_binding(policy):
    p,path,state,write,c=policy;assert not c.allowed(p.model_copy(update={'model':'b'}));path.unlink();assert not c.allowed(p)

def test_opt_in(policy):
    p,*_=policy;assert QualificationCircuit().allowed(p);assert not QualificationCircuit('/missing').allowed(p)

def test_custody():
    key=b'a'*32;raw=b'private expected labels';enc=seal(raw,key);assert raw not in enc and unseal(enc,key)==raw;assert seal(raw,key)!=enc
    for k,data in [(b'b'*32,enc),(key,enc[:-1]+bytes([enc[-1]^1]))]:
        with pytest.raises(InvalidTag):unseal(data,k)

def test_registry(tmp_path):
    r={'x':1};k=register(tmp_path,r);assert read(tmp_path,k)==r and register(tmp_path,r)==k
    (tmp_path/(k+'.json')).write_text('{}')
    with pytest.raises(ValueError):read(tmp_path,k)

def dataset():
    b='a'*64;c='b'*64;groups=[str(i) for i in range(30)];plan=dict(hypothesis='improve',groups=groups,baseline=b,candidate=c,minimum_delta=.1)
    outcomes=[dict(group=g,arm=a,correct=a==c,critical=False,cost=2 if a==c else 1) for g in groups for a in (b,c)]
    return plan,outcomes

def test_experiment():
    p,o=dataset();r=evaluate(p,o);assert r['screen_pass'] and r['wins']==30 and r['mean_cost_delta']==1 and not r['production_authority'];o[1]['correct']=False;o[1]['critical']=True;assert not evaluate(p,o)['screen_pass']

def test_incomplete_and_duplicate():
    p,o=dataset()
    for bad in (o[:-1],o+[o[0]]):
        with pytest.raises(ValueError):evaluate(p,bad)

def test_failure():
    assert failure_case('source','yes','no')['partition']=='development'
    with pytest.raises(ValueError):failure_case('source','yes','yes')

def test_freshness():
    assert freshness_weight(1,0,10,10)==.5 and freshness_weight(1,0,10,10,withdrawn=True)==0
    with pytest.raises(ValueError):freshness_weight(1,20,10,10)

def test_tribunal():
    s=[dict(verifier='a',label='supported'),dict(verifier='b',label='supported')];assert tribunal(s,2)=='supported_by_panel';assert tribunal(s[:1],2)=='unverified';s[1]['label']='contradicted';assert tribunal(s,2)=='contested'
    with pytest.raises(ValueError):tribunal([s[0],s[0]],2)

def test_contract_guard():
    r={'operation':'a','consent':'memory'};assert check({'a':contract_hash(r)},[r])==1
    with pytest.raises(ValueError):check({'a':contract_hash(r)},[])
    with pytest.raises(ValueError):check({'a':contract_hash(r)},[r|{'consent':'training'}])

@pytest.mark.asyncio
async def test_router_policy_blocks_before_transport(policy):
    import httpx
    from types import SimpleNamespace
    from skylee.router import Router,Run,InferenceError
    p,path,state,write,c=policy;write(revision=2,eligible=[])
    class Redis:
        async def exists(self,k):return False
    r=Router(SimpleNamespace(providers=[p]),Redis());r.qualification_circuit=c
    await r.http.aclose();seen=[]
    def handler(req):seen.append(req);raise AssertionError('Unexpected egress')
    r.http=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(InferenceError):await r.complete([{'role':'user','content':'hi'}],1,False,64,Run())
        assert not seen
    finally:await r.close()
