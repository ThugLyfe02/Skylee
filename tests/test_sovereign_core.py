import asyncio,base64,copy,os
from types import SimpleNamespace
import pytest
from cryptography.exceptions import InvalidSignature
from skylee.sovereign.provenance import ReceiptSigner,verify_receipt,merkle_root
from skylee.sovereign.orchestration import Node,validate_plan,compile_plan,pool_probabilities,reviewed_answer
from skylee.sovereign.common import BudgetRouter,BudgetExceeded
from skylee.sovereign.security import NitroRecipientKMS
from skylee.sovereign.service import catalog
from skylee.config import Provider

def signer():
    return ReceiptSigner(SimpleNamespace(mode='local',master=base64.urlsafe_b64encode(os.urandom(32)).decode()))

def test_receipt_authenticates_committed_content_but_not_retention(monkeypatch):
    monkeypatch.delenv('RECEIPT_SIGNING_KEY',raising=False)
    key=signer(); r=key.issue('one',{'prompt':'private','output':'answer'},{'internal_capture':True},{'name':'local'})
    result=verify_receipt(r,key.public,{'prompt':'private','output':'answer'})
    assert result['signature_valid'] and not result['assurance']['upstream_deletion_proven']
    assert result['assurance']['hardware_attestation']=='not_verified'
    assert 'private' not in str(r)
    with pytest.raises(ValueError):verify_receipt(r,key.public,{'prompt':'different'})
    with pytest.raises(ValueError):verify_receipt(r,signer().public)
    tampered=copy.deepcopy(r);tampered['claims']['assurance']['upstream_deletion_proven']=True
    with pytest.raises(InvalidSignature):verify_receipt(tampered,key.public)

def test_merkle_order_and_domain_separation():
    assert merkle_root({'b':'2','a':'1'})==merkle_root({'a':'1','b':'2'})
    assert merkle_root({'a':'12'})!=merkle_root({'a':'1','b':'2'})
    assert merkle_root({'a':'1'})!=merkle_root({'b':'1'})

def test_topology_rejects_cycle_missing_and_duplicate():
    for mode in ('review','dialectic'):assert validate_plan(compile_plan(mode))
    for nodes in ([Node('a',('b',)),Node('b',('a',))],[Node('a',('missing',))],[Node('a',()),Node('a',())]):
        with pytest.raises(ValueError):validate_plan(nodes)

def test_log_pool_boundary_values_and_balance():
    assert pool_probabilities([.9,.1],[1,1])==pytest.approx(.5)
    assert .5<pool_probabilities([.9,.1],[2,1])<.9
    assert 0<pool_probabilities([0,1],[1,1])<1

@pytest.mark.asyncio
async def test_shared_budget_is_atomic_and_local_only():
    class Local:
        async def complete(self,*args):await asyncio.sleep(.001);return 'ok'
    router=BudgetRouter(Local(),max_calls=1,max_tokens=256)
    results=await asyncio.gather(*(router.complete([{'role':'user','content':'x'}],max_tokens=128) for _ in range(2)),return_exceptions=True)
    assert results.count('ok')==1 and sum(isinstance(x,BudgetExceeded) for x in results)==1
    with pytest.raises(PermissionError):await router.complete([],external=True)

@pytest.mark.asyncio
async def test_review_fails_closed_on_fabricated_citation():
    class Local:
        async def complete(self,messages,**kwargs):
            return '[11111111-1111-1111-1111-111111111111:1:0]'
    with pytest.raises(ValueError):await reviewed_answer(Local(),[{'role':'user','content':'No evidence'}])

@pytest.mark.asyncio
async def test_review_never_releases_partial_failed_branch():
    class Local:
        async def complete(self,messages,**kwargs):
            if 'Audit the draft' in messages[-1]['content']:raise RuntimeError('critic unavailable')
            return 'unverified draft'
    with pytest.raises(ExceptionGroup):await reviewed_answer(Local(),[{'role':'user','content':'question'}])

@pytest.mark.asyncio
async def test_dialectic_respects_shared_single_slot_endpoint():
    class Local:
        active=0
        maximum=0
        async def complete(self,messages,**kwargs):
            self.active+=1;self.maximum=max(self.maximum,self.active)
            await asyncio.sleep(.001)
            self.active-=1
            kwargs['run'].model=kwargs['run'].pinned_provider
            return 'Bounded supported review.'
    local=Local()
    providers=[Provider(name=name,kind='local',base_url='http://ollama:11434/v1',model=name,tier=2,max_parallel=1) for name in ('a','b')]
    answer,report,_=await reviewed_answer(local,[{'role':'user','content':'test'}],mode='dialectic',providers=providers)
    assert answer and local.maximum==1 and report['distinct_models']==2

def test_nitro_adapter_rejects_plaintext_data_key():
    class KMS:
        def generate_data_key(self,**kwargs):
            assert kwargs['Recipient']['KeyEncryptionAlgorithm']=='RSAES_OAEP_SHA_256'
            return {'Plaintext':b'forbidden','CiphertextBlob':b'wrapped'}
    client=NitroRecipientKMS(KMS(),'arn:aws:kms:us-east-1:123456789012:key/test')
    with pytest.raises(RuntimeError):client.generate(b'quote',{'purpose':'unit-test'})

def test_registry_has_unique_typed_operations_and_no_shell_dispatch():
    entries=catalog();names=[x['operation'] for x in entries]
    assert len(names)==len(set(names)) and len(names)>=45
    for name in ('formal.solve','workflow.review','knowledge.hypergraph_extract','training.export','security.privacy_plan','artifact.execute'):
        assert name in names
    assert all(x['input_schema']['type']=='object' for x in entries)

@pytest.mark.asyncio
async def test_browser_can_preflight_consent_updates():
    import httpx
    from skylee.main import app
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://gateway.test') as client:
        response=await client.options('/v1/sovereign/consents/memory',headers={
            'Origin':'http://localhost:5173','Access-Control-Request-Method':'PUT',
            'Access-Control-Request-Headers':'authorization,content-type'})
    assert response.status_code==200
    assert 'PUT' in response.headers['access-control-allow-methods']
