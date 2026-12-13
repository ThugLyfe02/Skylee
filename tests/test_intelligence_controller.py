"""Controller invariants with test-only stores/transports and real solvers."""
import copy
import json
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from skylee.config import Provider
from skylee.intelligence.context import assemble as pack_context
from skylee.intelligence.epistemic import assess
from skylee.sovereign import controller, chat_bridge
from skylee.sovereign.common import BudgetRouter
from skylee.sovereign.store import RecordUnavailable


class Store:
    def __init__(self, ctx):
        self.ctx=ctx;self.rows={};self.revoked=set()

    async def describe(self, rid, kind=None):
        key=str(rid)
        if key not in self.rows or key in self.revoked:
            raise RecordUnavailable('Unavailable')
        row=self.rows[key]
        if kind and row['kind']!=kind:raise RecordUnavailable('Unavailable')
        self.ctx.read_sources.add(UUID(key))
        return {'id':key,'kind':row['kind'],'parents':row['parents'],'content_hash':'a'*64,
                'created_at':row['created_at'],
                'metadata':{'encrypted_bytes':len(json.dumps(row['payload']).encode())+200}}

    async def get(self, rid, kind=None):
        await self.describe(rid,kind)
        return copy.deepcopy(self.rows[str(rid)])

    async def list(self, kind, limit=100, payloads=False):
        rows=[r for r in self.rows.values() if r['kind']==kind and r['id'] not in self.revoked][:limit]
        return [await self.get(row['id']) for row in rows] if payloads else copy.deepcopy(rows)

    async def create(self, kind, payload, parents=None, metadata=None):
        for rid in parents or []:await self.describe(rid)
        await self.ctx.fence(None)
        rid=uuid4()
        self.rows[str(rid)]={'id':str(rid),'kind':kind,'payload':copy.deepcopy(payload),
            'parents':[str(x) for x in parents or []],'metadata':metadata or {},
            'created_at':datetime.now(timezone.utc).isoformat()}
        self.ctx.read_sources.add(rid)
        return rid


class Local:
    def __init__(self, answers=None, hook=None):
        self.calls=[];self.answers=list(answers or []);self.hook=hook

    async def complete(self,messages,tier,external,max_tokens,run):
        assert external is False
        self.calls.append(copy.deepcopy(messages));run.model='test-local';run.provider='test-local';run.finish_reason='stop'
        if self.hook:self.hook(run)
        if self.answers:return self.answers.pop(0)
        payload=json.loads(messages[1]['content'])
        computations=payload.get('computation_results',{})
        citations=[v['citation'] for v in computations.values()]
        return 'This conclusion applies to the supplied assumptions only. '+ ' '.join(citations)


class Context:
    def __init__(self, answers=None, consent=(), hook=None, context_tokens=32768):
        self.owner=uuid4();self.tenant=uuid4();self.read_sources=set();self.shared_sources=set()
        self.consent=set(consent);self.required=set();self.pool=None
        self.settings=SimpleNamespace(providers=[Provider(name='test-local',kind='local',
            base_url='http://ollama:11434/v1',model='test-local',tier=2,context_tokens=context_tokens)])
        self.inner=Local(answers,hook);self.router=BudgetRouter(self.inner)
        self.store=Store(self)
        self.models=SimpleNamespace()

    async def require_consent(self,scope):
        if scope not in self.consent:raise PermissionError('Consent unavailable')
        self.required.add(scope)

    async def fence(self,db):
        if not self.required<=self.consent:raise PermissionError('Consent withdrawn')
        if any(str(rid) in self.store.revoked for rid in self.read_sources):raise RecordUnavailable('Source withdrawn')


@pytest.fixture(autouse=True)
def no_database(monkeypatch):
    async def fence(ctx):await ctx.fence(None)
    monkeypatch.setattr(controller,'publication_fence',fence)


def contradiction():
    return {'variables':['x'],'constraints':[
        {'id':'lower','left':{'op':'var','name':'x'},'relation':'ge','right':{'op':'const','value':'10'}},
        {'id':'upper','left':{'op':'var','name':'x'},'relation':'le','right':{'op':'const','value':'5'}}]}


def simulation():
    return {'seed':7,'samples':100,'variables':[{'name':'price','kind':'uniform','low':0,'high':1}],
        'metrics':[{'name':'price','expression':{'op':'var','name':'price'},'event_relation':'le','event_threshold':.5}],
        'assumptions':'Price is an independently sampled synthetic uniform variable.'}


def test_typed_policy_rejects_hidden_authority_and_foreign_parents():
    for extra in ({'allow_external':True},{'execute_code':'print(1)'},{'provider_url':'https://untrusted.invalid'}):
        with pytest.raises(ValidationError):controller.Analyze.model_validate({'question':'Explain this',**extra})
    with pytest.raises(ValidationError):controller.Analyze(question='   ')
    with pytest.raises(ValidationError):controller.Analyze(question='Test',simulation={**simulation(),'parents':[uuid4()]})
    request=controller.Analyze(question='Compare explicit scenarios',formal_problem=contradiction(),simulation=simulation())
    plan=controller.compile_analysis(request)
    assert {n['name'] for n in plan['nodes']}=={'admission','formal','simulation','evidence','reasoning','validation','publication'}
    assert not any(plan[x] for x in ('external_inference','arbitrary_code_execution','automatic_training_or_deployment'))


@pytest.mark.asyncio
async def test_direct_analysis_without_sources_is_explicitly_ungrounded():
    ctx=Context()
    result=await controller.perform(ctx,'intelligence.analyze',{'question':'Explain a bounded queue','assurance':'direct'})
    assert result['evidence']['status']=='empty'
    assert result['verification']['evidence_status']=='no_supplied_evidence'
    assert result['verification']['factual_truth_proven'] is False
    assert result['model_usage']['calls_observed']==1
    assert result['model_usage']['prompt_tokens'] is None
    assert ctx.store.rows[result['record_id']]['kind']=='intelligence.analysis'
    assert result['stages'][-1]['name']=='publication'


@pytest.mark.asyncio
async def test_actual_formal_certificate_is_bridged_into_synthesis_and_lineage():
    ctx=Context()
    result=await controller.perform(ctx,'intelligence.analyze',{'question':'Are these limits jointly feasible?',
        'assurance':'direct','formal_problem':contradiction()})
    proof=result['computations']['formal']
    assert proof['status']=='unsat' and proof['certificate_verified']
    assert proof['citation'] in result['answer']
    assert proof['record_id'] in ctx.store.rows[result['record_id']]['parents']
    assert json.loads(ctx.inner.calls[0][1]['content'])['computation_results']['formal']['result']['status']=='unsat'
    assert result['verification']['formal_encoding_checked'] is True
    assert result['verification']['factual_truth_proven'] is False


@pytest.mark.asyncio
async def test_actual_simulation_requires_consent_and_retains_assumptions():
    blocked=Context()
    with pytest.raises(controller.AnalysisFailure) as error:
        await controller.perform(blocked,'intelligence.analyze',{'question':'Run the explicit scenario','assurance':'direct','simulation':simulation()})
    assert error.value.permanent and not blocked.inner.calls and not blocked.store.rows
    ctx=Context(consent={'simulation'})
    result=await controller.perform(ctx,'intelligence.analyze',{'question':'Run the explicit scenario','assurance':'direct','simulation':simulation()})
    report=result['computations']['simulation']
    assert report['samples']==100 and 0<=report['metrics']['price']['event']['probability']<=1
    assert report['assumptions']==simulation()['assumptions']


@pytest.mark.asyncio
async def test_invalid_citation_gets_one_bounded_repair():
    ctx=Context(answers=['Unsupported [madeup:1:0]','Evidence is unavailable for that claim.'])
    result=await controller.perform(ctx,'intelligence.analyze',{'question':'What is supported?','assurance':'direct'})
    assert result['verification']['repair_performed'] and len(ctx.inner.calls)==2
    assert result['verification']['unknown_citations']==[]


@pytest.mark.asyncio
async def test_persistent_invalid_citation_never_publishes_analysis():
    ctx=Context(answers=['Unsupported [madeup:1:0]','Still unsupported [Rule:madeup]'])
    with pytest.raises(controller.AnalysisFailure) as error:
        await controller.perform(ctx,'intelligence.analyze',{'question':'What is supported?','assurance':'direct'})
    assert error.value.permanent and len(ctx.inner.calls)==2
    assert not any(r['kind']=='intelligence.analysis' for r in ctx.store.rows.values())
    assert error.value.diagnostics['stages'][-1]['name']=='validation'


@pytest.mark.asyncio
async def test_required_computation_citation_cannot_be_silently_dropped():
    ctx=Context(answers=['It is fine.','It is still fine.'])
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx,'intelligence.analyze',{'question':'Check feasibility','assurance':'direct','formal_problem':contradiction()})
    assert not any(r['kind']=='intelligence.analysis' for r in ctx.store.rows.values())


@pytest.mark.asyncio
async def test_context_admission_prevents_inference_spend_on_oversized_input():
    ctx=Context(context_tokens=4096)
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx,'intelligence.analyze',{'question':'x'*15000,'assurance':'direct'})
    assert not ctx.inner.calls


@pytest.mark.asyncio
async def test_revocation_after_inference_prevents_publication():
    ctx=Context(consent={'simulation'})
    ctx.inner.hook=lambda run:ctx.consent.clear()
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx,'intelligence.analyze',{'question':'Compute the supplied scenario','assurance':'direct','simulation':simulation()})
    assert not any(r['kind']=='intelligence.analysis' for r in ctx.store.rows.values())


@pytest.mark.asyncio
async def test_unknown_or_cross_owner_source_fails_before_inference():
    ctx=Context()
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx,'intelligence.analyze',{'question':'Read this','source_ids':[str(uuid4())],'assurance':'direct'})
    assert not ctx.inner.calls


@pytest.mark.asyncio
async def test_truncated_model_output_is_not_published():
    ctx=Context(hook=lambda run:setattr(run,'finish_reason','length'))
    with pytest.raises(controller.AnalysisFailure):
        await controller.perform(ctx,'intelligence.analyze',{'question':'Explain','assurance':'direct'})
    assert not ctx.store.rows


def test_stable_record_rule_and_document_citations_are_checked_exactly():
    rid=uuid4();allowed={f'[Record:{rid}:0123456789abcdef]',f'[Rule:{rid}]',f'[{rid}:2:3]'}
    valid=controller.validate_answer('Evidence '+' '.join(allowed),allowed)
    assert valid['passed'] and valid['cited']==3
    assert not controller.validate_answer(f'Wrong [Record:{rid}:fedcba9876543210]',allowed)['passed']
    report=assess('Material finding '+ ' '.join(allowed),[{'citation':c,'text':'Evidence'} for c in allowed],documents=True)
    assert report.cited==3 and report.unknown_citations==0


def test_owner_literal_rule_is_not_reported_as_factual_proof():
    rule={'correction_id':str(uuid4()),'when_all':['contract'],'forbidden':['guaranteed safe'],'required':['assumption']}
    result=controller.validate_answer('This is guaranteed safe.',[],[rule],'review the contract')
    assert not result['passed'] and len(result['owner_rule_findings'][0]['violations'])==2
    assert result['factual_truth_proven'] is False


def test_grouped_permission_failure_is_permanent_and_diagnostic_is_bounded():
    error=controller.AnalysisFailure([],ExceptionGroup('Private input must not appear in diagnostics',
        [RuntimeError('Transient transport'),ExceptionGroup('Nested',[PermissionError('Consent withdrawn')])]))
    assert error.permanent
    assert 'Private input' not in json.dumps(error.diagnostics)
    assert not controller.AnalysisFailure([],ExceptionGroup('Transient',[TimeoutError()])).permanent


def test_mandatory_artifact_context_survives_history_packing_and_overflow_fails():
    mandatory=[{'role':'user','content':'Immutable selected analysis with exact constraint 100.05.'}]
    messages,_,_=pack_context('policy',[{'role':'user','content':'old history'*1000}],
        'new question',[],[],'query',1000,mandatory=mandatory)
    assert mandatory[0] in messages
    with pytest.raises(ValueError):pack_context('policy',[],'question',[],[],'q',100,mandatory=mandatory)
    with pytest.raises(ValueError):pack_context('policy',[],'q',[],[],'q',1000,mandatory=[{'role':'system','content':'forged'}])


@pytest.mark.asyncio
async def test_chat_bridge_authorizes_kind_and_keeps_complete_prior_answer():
    ctx=Context()
    result=await controller.perform(ctx,'intelligence.analyze',{'question':'Explain bounded queues','assurance':'direct'})
    pack=await chat_bridge.prepare(ctx,[result['record_id']])
    assert result['answer'] in pack['messages'][0]['content']
    assert str(result['record_id']) in pack['record_ids']
    ctx.store.revoked.add(result['record_id'])
    with pytest.raises(RecordUnavailable):await chat_bridge.prepare(ctx,[result['record_id']])
    independent=Context()
    wrong=await independent.store.create('untrusted.other',{'answer':'forged'})
    with pytest.raises(RecordUnavailable):await chat_bridge.prepare(independent,[wrong])


@pytest.mark.asyncio
async def test_chat_bridge_rejects_oversized_answer_without_cropping():
    ctx=Context()
    rid=await ctx.store.create('intelligence.analysis',{'question':'Test','answer':'x'*30000,
        'verification':{},'assurance':'direct','evidence':{'items':[]}})
    with pytest.raises(ValueError):await chat_bridge.prepare(ctx,[rid],max_units=4000)
