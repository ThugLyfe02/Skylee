"""Withdrawal regressions exercise production learning functions with test-only I/O."""
import json
from contextlib import asynccontextmanager
from types import SimpleNamespace
from uuid import uuid4

import pytest

from skylee import rag, worker
from skylee.config import Provider
from skylee.sovereign import lineage


class Database:
    def __init__(self, compiled=None):
        self.queries=[];self.writes=[];self.compiled=compiled

    async def fetchrow(self,query,*args):
        self.queries.append((query,args))
        if 'prompt_redacted,response_redacted' in query:
            return {'prompt_redacted':'Explain the explicit limit.','response_redacted':'The explicit limit is 100 units.',
                    'feedback':None,'compiled_cipher':b'compiled' if self.compiled else None}
        if 'feedback,deleted_at' in query:return {'feedback':None,'deleted_at':None}
        raise AssertionError(query)

    async def fetchval(self,query,*args):
        self.queries.append((query,args))
        if 'SELECT evidence' in query:return {'status':'not_document_grounded'}
        raise AssertionError(query)

    async def fetch(self,query,*args):
        self.queries.append((query,args))
        if 'retrieval_traces' in query:return []
        raise AssertionError(query)

    async def execute(self,query,*args):
        self.writes.append((query,args));return 'INSERT 1'


class Vault:
    def __init__(self,compiled=None):self.opened=[];self.compiled=compiled
    def open(self,value,aad):
        self.opened.append((value,aad))
        if value==b'compiled':return self.compiled
        return {'prompt':'Explain','response':'Scoped example'}
    def seal(self,value,aad):return json.dumps(value).encode()


class Models:
    async def vectors(self,*args,**kwargs):return [[0.1,0.2,0.3]]


class Judge:
    def __init__(self):self.calls=[]
    async def structured(self,messages,tier,external,max_tokens,run,**kwargs):
        assert external is False
        self.calls.append(messages)
        return worker.Grade(faithfulness=.95,context_recall=.96,adherence=.97,rationale='Test-only judge result',claims=[])


def evaluation(monkeypatch,source_states,compiled=None):
    db=Database(compiled);scope=SimpleNamespace(tenant=uuid4(),user=uuid4());source=uuid4();checks=[]
    states=iter(source_states)

    @asynccontextmanager
    async def scoped(pool,tenant):
        assert tenant==scope.tenant
        yield db

    async def source_live(ctx,connection,rid,lock=False):
        assert ctx.tenant==scope.tenant and ctx.owner==scope.user
        assert connection is db and rid==source and lock
        checks.append(rid);return next(states)

    async def audit(*args,**kwargs):db.writes.append(('audit',args))
    async def lease(*args):return None
    monkeypatch.setattr(worker,'scoped',scoped)
    monkeypatch.setattr(worker,'source_live',source_live)
    monkeypatch.setattr(worker,'audit',audit)
    instance=object.__new__(worker.Worker)
    instance.s=SimpleNamespace(providers=[Provider(name='test-local',kind='local',base_url='http://ollama:11434/v1',model='test',tier=2,context_tokens=32768)])
    instance.pool=None;instance.vault=Vault(compiled);instance.models=Models();instance.router=Judge();instance.assert_lease=lease
    job={'tenant_id':scope.tenant,'owner_id':scope.user,'resource_id':source,'id':uuid4(),'lease_token':uuid4()}
    return instance,job,db,checks


@pytest.mark.asyncio
async def test_queued_evaluation_with_withdrawn_source_never_decrypts_or_judges(monkeypatch):
    instance,job,db,checks=evaluation(monkeypatch,[False])
    await instance.evaluate(job)
    assert len(checks)==1 and not instance.router.calls and not instance.vault.opened
    assert not db.queries and not db.writes


@pytest.mark.asyncio
async def test_withdrawal_while_judge_runs_cannot_recreate_example_or_evaluation(monkeypatch):
    instance,job,db,checks=evaluation(monkeypatch,[True,False])
    await instance.evaluate(job)
    assert len(instance.router.calls)==1 and len(checks)==2
    assert not db.writes


@pytest.mark.asyncio
async def test_live_source_can_create_candidate_only_after_second_source_fence(monkeypatch):
    instance,job,db,checks=evaluation(monkeypatch,[True,True])
    await instance.evaluate(job)
    assert len(checks)==2
    assert any('INSERT INTO few_shot_examples' in sql for sql,_ in db.writes)
    assert any('INSERT INTO evaluations' in sql for sql,_ in db.writes)
    assert not any("status='approved'" in sql for sql,_ in db.writes)


@pytest.mark.asyncio
async def test_judge_receives_actual_frozen_artifact_reference_with_authority(monkeypatch):
    reference={'citation':f'[Record:{uuid4()}:0]','text':'The explicit limit is 100 units.',
               'authority':'prior_model_analysis'}
    instance,job,db,checks=evaluation(monkeypatch,[True,True],{'intelligence_references':[reference]})
    await instance.evaluate(job)
    payload=json.loads(instance.router.calls[0][1]['content'])
    assert payload['sources']==[reference]
    # No quote-verified claims were produced; a positive score alone is insufficient.
    assert not any('INSERT INTO few_shot_examples' in sql for sql,_ in db.writes)


@pytest.mark.asyncio
async def test_oversized_reference_set_never_reaches_judge(monkeypatch):
    instance,job,db,checks=evaluation(monkeypatch,[True],{'intelligence_references':[{}]*513})
    with pytest.raises(ValueError,match='reference bounds'):await instance.evaluate(job)
    assert not instance.router.calls and not db.writes


@pytest.mark.asyncio
async def test_example_reuse_filters_withdrawn_ancestry_and_returns_lineage(monkeypatch):
    p=SimpleNamespace(tenant=uuid4(),user=uuid4());live=uuid4();withdrawn=uuid4()
    rows=[{'id':uuid4(),'interaction_id':live,'example_cipher':b'live'},
          {'id':uuid4(),'interaction_id':withdrawn,'example_cipher':b'withdrawn'}]
    checks=[];vault=Vault()
    class Examples:
        async def fetch(self,query,*args):
            assert "e.status='approved'" in query and "i.state='complete'" in query
            assert args[:2]==(p.tenant,p.user)
            return rows
    db=Examples()
    @asynccontextmanager
    async def scoped(pool,tenant):
        assert tenant==p.tenant
        yield db
    async def source_live(ctx,connection,rid,lock=False):
        assert (ctx.tenant,ctx.owner)==(p.tenant,p.user) and connection is db and lock
        checks.append(rid);return rid==live
    monkeypatch.setattr(rag,'scoped',scoped);monkeypatch.setattr(lineage,'source_live',source_live)
    result=await rag.examples(None,Models(),vault,p,'Question')
    assert checks==[live,withdrawn]
    assert len(result)==1 and result[0]['source_interaction_id']==str(live)
    assert [value for value,_ in vault.opened]==[b'live']
