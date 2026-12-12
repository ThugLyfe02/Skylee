import io,os,base64,json
from datetime import datetime,timezone,timedelta
from types import SimpleNamespace
import httpx,pytest
from cryptography.exceptions import InvalidTag
from skylee.crypto import Vault,context,ObjectWriter,read_object
from skylee.pii import Masker,Rehydrator
from skylee.config import Provider
from skylee.router import Router,Run,Interrupted,complexity

def vault(): return Vault(SimpleNamespace(mode='local',master=base64.urlsafe_b64encode(os.urandom(32)).decode(),kms=None))

def test_envelope_context_isolation():
    v=vault();aad=context('tenant-a','user-a','resource','prompt');blob=v.seal({'private':'value'},aad)
    assert v.open(blob,aad)=={'private':'value'}
    with pytest.raises(InvalidTag):v.open(blob,context('tenant-b','user-a','resource','prompt'))
    with pytest.raises(InvalidTag):v.open(blob,context('tenant-a','user-a','resource','response'))
    assert b'private' not in blob

def test_envelope_tamper():
    v=vault();a=b'context';x=json.loads(v.seal('secret',a));raw=bytearray(base64.urlsafe_b64decode(x['cipher']));raw[0]^=1;x['cipher']=base64.urlsafe_b64encode(raw).decode()
    with pytest.raises(InvalidTag):v.open(json.dumps(x).encode(),a)

def test_object_roundtrip_and_terminal_authentication():
    v=vault();a=b'object';fp=io.BytesIO();w=ObjectWriter(fp,v,a);w.write(b'abc');w.write(b'def'*1000);w.close();data=fp.getvalue()
    assert b''.join(read_object(io.BytesIO(data),v,a))==b'abc'+b'def'*1000
    with pytest.raises(ValueError):b''.join(read_object(io.BytesIO(data[:-1]),v,a))
    with pytest.raises(ValueError):b''.join(read_object(io.BytesIO(data+b'extra'),v,a))
    with pytest.raises(InvalidTag):b''.join(read_object(io.BytesIO(data),v,b'other'))

def test_mask_and_rehydrate_across_every_boundary():
    source='Email jane@example.org, SSN 123-45-6789. Email jane@example.org.';red,m=Masker().mask(source)
    assert 'jane@example.org' not in red and '123-45-6789' not in red and len(m)==2
    for pos in range(len(red)+1):
        r=Rehydrator(m);assert r.feed(red[:pos])+r.feed(red[pos:])+r.feed('',True)==source
    r=Rehydrator(m);assert ''.join(r.feed(ch) for ch in red)+r.feed('',True)==source

def test_mask_projection_does_not_store_mapping():
    result=Masker().projection('email jane@example.org')
    assert result=='email [EMAIL]'

def test_provider_policy_denies_unknown_endpoint_and_missing_approval(monkeypatch):
    with pytest.raises(ValueError):Provider(name='bad',kind='openai',base_url='https://evil.example/v1',model='x',tier=1)
    with pytest.raises(ValueError):Provider(name='unapproved',kind='openai',base_url='https://api.openai.com/v1',model='x',tier=1)
    p=Provider(name='expired',kind='openai',base_url='https://api.openai.com/v1',model='x',tier=1,key_env='OPENAI_API_KEY',approval='ticket',expires=datetime.now(timezone.utc)-timedelta(days=1));monkeypatch.setenv('OPENAI_API_KEY','key');assert not p.authorized()

def test_routing_tier():
    assert complexity('hello')==1
    assert complexity('design an architecture')==2
    assert complexity('hello',1)==2

class EphemeralRedis:
    async def exists(self,k):return False
    async def get(self,k):return None
    async def eval(self,*a):return 1

def providers():return [Provider(name='a',kind='local',base_url='http://ollama:11434/v1',model='a',tier=1),Provider(name='b',kind='local',base_url='http://ollama:11434/v1',model='b',tier=2)]

def event(text):return ('data: '+json.dumps({'choices':[{'delta':{'content':text},'finish_reason':None}]})+'\n\n').encode()

@pytest.mark.asyncio
async def test_router_failover_before_output():
    seen=[]
    def handle(r):
        model=json.loads(r.content)['model'];seen.append(model)
        if model=='a':return httpx.Response(503)
        return httpx.Response(200,content=event('ok')+b'data: [DONE]\n\n')
    r=Router(SimpleNamespace(providers=providers()),EphemeralRedis());await r.http.aclose();r.http=httpx.AsyncClient(transport=httpx.MockTransport(handle));run=Run()
    try: assert await r.complete([{'role':'user','content':'hi'}],1,False,64,run)=='ok';assert seen==['a','b'];assert run.provider=='b'
    finally:await r.close()

@pytest.mark.asyncio
async def test_no_silent_failover_after_output():
    seen=[]
    def handle(r):
        seen.append(json.loads(r.content)['model']);return httpx.Response(200,content=event('partial'))
    r=Router(SimpleNamespace(providers=providers()),EphemeralRedis());await r.http.aclose();r.http=httpx.AsyncClient(transport=httpx.MockTransport(handle));out=[]
    try:
        with pytest.raises(Interrupted):
            async for text in r.stream([{'role':'user','content':'hi'}],1,False,64,Run()):out.append(text)
        assert out==['partial'] and seen==['a']
    finally:await r.close()

@pytest.mark.asyncio
async def test_structured_repair():
    seen=[]
    def handle(r):
        seen.append(json.loads(r.content));text='not valid JSON' if len(seen)==1 else '{"answer":"valid","citations":[]}'
        return httpx.Response(200,content=event(text)+b'data: [DONE]\n\n')
    r=Router(SimpleNamespace(providers=providers()),EphemeralRedis());await r.http.aclose();r.http=httpx.AsyncClient(transport=httpx.MockTransport(handle))
    try:
        value=await r.structured([{'role':'user','content':'hi'}],1,False,100,Run());assert value.answer=='valid';assert len(seen)==2;assert 'validation' in seen[1]['messages'][0]['content'].lower()
    finally:await r.close()

@pytest.mark.asyncio
async def test_external_provider_not_selected_without_explicit_permission(monkeypatch):
    monkeypatch.setenv('OPENAI_API_KEY','test');external=Provider(name='x',kind='openai',base_url='https://api.openai.com/v1',model='approved-model',tier=2,key_env='OPENAI_API_KEY',approval='ticket',expires=datetime.now(timezone.utc)+timedelta(days=1));r=Router(SimpleNamespace(providers=[external]),EphemeralRedis())
    try:assert not await r.candidates(1,False);assert len(await r.candidates(1,True))==1;assert r.payload(external,[],10,True)['store'] is False
    finally:await r.close()
