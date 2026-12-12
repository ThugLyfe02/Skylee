"""AXIOM numerical, signature and final-audit tests; model transport is explicit test I/O."""
from __future__ import annotations
import asyncio, copy, io, itertools, json, math, wave
from types import SimpleNamespace
from uuid import uuid4
import numpy as np
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError
from skylee.sovereign import axiom, axiom_math as m, axiom_protocol as p, axiom_engineering as e, axiom_audio as a, axiom_review as r, orchestration, discovery

ASSUMPTIONS='Owner-reviewed illustrative finite model; observations are declared rather than independently measured.'

def world(**updates):return m.WorldModel(**({'hypotheses':['A','B'],'prior':[.5,.5],'likelihoods':[[.9,.1]],'assumptions':ASSUMPTIONS}|updates))

def test_bayesian_free_energy_identity():
    out=m.free_energy(world());assert out['posterior']==pytest.approx({'A':.9,'B':.1});assert out['negative_log_evidence']==pytest.approx(math.log(2));assert out['identity_error']<1e-12

@pytest.mark.parametrize('n',[0,1,10,128])
def test_world_long_likelihood_products(n):
    out=m.free_energy(world(likelihoods=[[.001,.002]]*n)); assert sum(out['posterior'].values())==pytest.approx(1);assert out['identity_error']<1e-9;assert all(math.isfinite(out[k]) for k in ('free_energy_nats','negative_log_evidence','posterior_entropy_nats'))

def test_impossible_observation_rejected():
    with pytest.raises(ValueError,match='impossible'):m.free_energy(world(prior=[1,0],likelihoods=[[0,1]]))

@pytest.mark.parametrize('update',[{'prior':[.3,.3]},{'prior':[1]},{'hypotheses':['A','A']},{'likelihoods':[[.2]]},{'likelihoods':[[float('nan'),.2]]}])
def test_world_malformed(update):
    with pytest.raises(ValidationError):world(**update)

def sheaf(sections,edges):return m.SheafModel(sections=[{'name':k,'values':[v],'precision':w} for k,v,w in sections],overlaps=[{'source':x,'target':y,'source_map':[[1]],'target_map':[[1]]} for x,y in edges],assumptions=ASSUMPTIONS)

def test_sheaf_conflict_without_cohomology():
    out=m.glue(sheaf([('A',0,1),('B',4,3)],[('A','B')]))
    assert out['h0_dimension']==1 and out['h1_dimension_graph_only']==0
    assert out['raw_residual_l2']==pytest.approx(4);assert out['projected_residual_l2']<1e-10
    assert [s['nearest_consistent'][0] for s in out['sections']]==pytest.approx([3,3])

def test_sheaf_nonzero_h1_can_be_fully_consistent():
    out=m.glue(sheaf([('A',2,1),('B',2,1),('C',2,1)],[('A','B'),('B','C'),('C','A')]))
    assert out['h1_dimension_graph_only']==1;assert out['raw_residual_l2']==0

@pytest.mark.parametrize('bad',[{'source':'A','target':'B','source_map':[[1,2]],'target_map':[[1]]},{'source':'A','target':'A','source_map':[[1]],'target_map':[[1]]},{'source':'A','target':'X','source_map':[[1]],'target_map':[[1]]}])
def test_sheaf_invalid_maps(bad):
    with pytest.raises(ValidationError):m.SheafModel(sections=[{'name':'A','values':[1]},{'name':'B','values':[2]}],overlaps=[bad],assumptions=ASSUMPTIONS)

def fork(**kw):return m.ForkModel(**({'initial':10,'floor':0,'volatility':2,'horizon':8,'seed':5,'paths':1024,'policies':[{'name':'down','drift':-5},{'name':'up','drift':2}], 'assumptions':ASSUMPTIONS}|kw))

def test_paired_forks_and_separate_holdout():
    f=fork();out=m.fork(f);assert out==m.fork(f);assert out['selected_policy']=='up';x,s=m._roll(f,6)[1];assert out['heldout']['survival']==float(s.mean());assert out['heldout']['terminal_quantiles']['p50']==pytest.approx(np.quantile(x,.5));assert 0<=out['heldout']['wilson_95'][0]<=out['heldout']['wilson_95'][1]<=1

def test_floor_checks_entire_path_including_initial_cost():
    f=fork(initial=10,volatility=0,horizon=2,policies=[{'name':'late','drift':50,'cost':11},{'name':'safe','drift':0}]);out=m.fork(f);assert out['training'][0]['survival']==0 and out['training'][1]['survival']==1;assert out['selected_policy']=='safe'

@pytest.mark.parametrize('seed',range(10))
def test_assignment_matches_brute_force(seed):
    rng=np.random.default_rng(seed);scores=rng.random((3,3));eligible=rng.random((3,3))>.3;req=m.MatchModel(capabilities=['a','b','c'],requirements=['x','y','z'],scores=scores.tolist(),eligible=eligible.tolist(),minimum_score=.25,assumptions=ASSUMPTIONS);out=m.match(req)
    best=0
    for choices in itertools.product(range(-1,3),repeat=3):
        assigned=[j for j in choices if j>=0]
        if len(assigned)!=len(set(assigned)):continue
        if any(j>=0 and (not eligible[i,j] or scores[i,j]<.25) for i,j in enumerate(choices)):continue
        best=max(best,sum(scores[i,j] for i,j in enumerate(choices) if j>=0))
    assert out['total_score']==pytest.approx(best)

def test_no_eligible_assignment():
    req=m.MatchModel(capabilities=['a'],requirements=['x'],scores=[[1]],eligible=[[False]],assumptions=ASSUMPTIONS);assert m.match(req)['unmatched_requirements']==['x']

def test_eligibility_rejects_nonboolean():
    with pytest.raises(ValidationError):m.MatchModel(capabilities=['a'],requirements=['x'],scores=[[1]],eligible=[[1]],assumptions=ASSUMPTIONS)

@pytest.mark.parametrize(('observed','status','gap'),[(None,'unknown',None),({'lower':'1/3','upper':'1/2'},'contradicted_by_declared_bounds','1/2'),({'lower':'1','upper':'2'},'supported_by_declared_bounds','0'),({'lower':'0','upper':'1'},'inconclusive_overlap','0'),({'lower':'3','upper':'4'},'contradicted_by_declared_bounds','1')])
def test_exact_premises(observed,status,gap):
    req=m.PremiseModel(premises=[{'key':'p','statement':'Declared ratio range','unit':'ratio','required':{'lower':'1','upper':'2'},'observed':observed,'evidence_indices':[0] if observed else []}],assumptions=ASSUMPTIONS);row=m.assess_premises(req)['premises'][0];assert row['status']==status and row['minimum_disjoint_gap']==gap

@pytest.mark.parametrize(('lower','upper'),[('2','1'),('1/0','2'),('1e3','2000'),('1000000000001','1000000000002')])
def test_bad_intervals(lower,upper):
    with pytest.raises(ValidationError):m.Interval(lower=lower,upper=upper)

def test_negotiation_refuses_negative_reservation_scenario():
    req=m.NegotiationModel(scenarios=['normal','shock'],probabilities=[.99,.01],reservation_utilities=[(0,0),(0,0)],alternatives=[{'name':'risky','utilities':[(100,100),(100,-1)]},{'name':'balanced','utilities':[(3,3),(1,1)]},{'name':'dominated','utilities':[(1,1),(0,0)]}],assumptions=ASSUMPTIONS);out=m.negotiate(req);assert out['selected_robust_option']=='balanced';assert out['expected_gain_pareto_frontier']==['balanced'];assert out['alternatives'][0]['violated_scenarios']==['shock']

def test_negotiation_has_no_robust_choice():
    req=m.NegotiationModel(scenarios=['s'],probabilities=[1],reservation_utilities=[(0,0)],alternatives=[{'name':'a','utilities':[(-1,4)]},{'name':'b','utilities':[(4,-1)]}],assumptions=ASSUMPTIONS);assert m.negotiate(req)['selected_robust_option'] is None

def task(name,train,test):return {'name':name,'train_x':[[x] for x in train],'train_y':[2*x for x in train],'test_x':[[x] for x in test],'test_y':[2*x for x in test]}
def meta():return m.MetaModel(dimensions=1,training_tasks=[task('t1',[1],[2]),task('t2',[3],[4])],evaluation_tasks=[task('e1',[5],[6]),task('e2',[7],[8])],rounds=16,assumptions=ASSUMPTIONS)
def test_meta_heldout_improves_simple_constructed_fixture():
    out=m.meta_adapt(meta());assert out['candidate_mean_loss']<out['baseline_mean_loss'];assert not out['automatic_promotion'];assert len(out['heldout'])==2

def test_meta_rejects_shared_example():
    x=meta().model_dump();x['evaluation_tasks'][0]['train_x']=[[1]];x['evaluation_tasks'][0]['train_y']=[2]
    with pytest.raises(ValidationError):m.MetaModel.model_validate(x)

def signing_fixture():
    key=Ed25519PrivateKey.generate();other=Ed25519PrivateKey.generate();pol=p.Policy(contract_id='demo',revision=1,signers={'auditor':key.public_key().public_bytes_raw().hex(),'other':other.public_key().public_bytes_raw().hex()},states=['draft','verified','closed'],initial='draft',terminal=['closed'],transitions=[{'source':'draft','target':'verified','event':'approve','signer':'auditor'},{'source':'verified','target':'closed','event':'close','signer':'auditor'}],valid_from='2026-01-01T00:00:00Z',valid_until='2027-01-01T00:00:00Z')
    def sign(data):return p.Event(**(data|{'signature':key.sign(p.signing_bytes(data)).hex()}))
    a=sign(dict(policy_sha256=p.policy_digest(pol),sequence=1,prev_sha256=p.GENESIS,event='approve',signer='auditor',observed_at='2026-02-01T00:00:00Z',payload_sha256='a'*64));b=sign(dict(policy_sha256=p.policy_digest(pol),sequence=2,prev_sha256=p.event_digest(a),event='close',signer='auditor',observed_at='2026-02-02T00:00:00Z',payload_sha256='b'*64));return pol,[a,b],sign

def test_real_ed25519_signed_event_chain():
    pol,events,_=signing_fixture();out=p.verify(p.ProtocolModel(policy=pol,events=events,assumptions=ASSUMPTIONS));assert out['current_state']=='closed' and out['terminal'] and out['events_verified']==2 and not out['external_actions_taken']

@pytest.mark.parametrize(('field','bad'),[('sequence',1),('prev_sha256','0'*64),('policy_sha256','0'*64),('observed_at','2027-01-01T00:00:00Z'),('observed_at','2026-01-01T00:00:00Z'),('signer','other'),('event','approve'),('payload_sha256','c'*64),('signature','0'*128)])
def test_signed_event_tamper_rejected(field,bad):
    pol,events,_=signing_fixture();events[1]=events[1].model_copy(update={field:bad})
    with pytest.raises(ValueError):p.verify(p.ProtocolModel(policy=pol,events=events,assumptions=ASSUMPTIONS))

def test_signed_event_cannot_move_to_another_policy():
    pol,events,_=signing_fixture();pol=pol.model_copy(update={'revision':2})
    with pytest.raises(ValueError):p.verify(p.ProtocolModel(policy=pol,events=events,assumptions=ASSUMPTIONS))

def system(safe):
    return {'title':'Reviewed service model','propositions':['authorized','complete'],'states':[{'id':'start','description':'initial','facts':[]},{'id':'approved','description':'authorized','facts':['authorized','complete'],'terminal':True},{'id':'rejected','description':'unprivileged','facts':[] if safe else ['complete'],'terminal':True}],'initial_states':['start'],'transitions':[{'id':'good','source':'start','action':'normal','target':'approved','interpretation':'Authorized operation completes'},{'id':'bad','source':'start','action':'unprivileged','target':'rejected','interpretation':'Unprivileged operation denied' if safe else 'Unprivileged operation completes'}],'invariants':[{'id':'authorization','when_all':['complete'],'require_all':['authorized'],'interpretation':'Completion requires authorization'}]}
def defense_req(**kw):return e.DefenseModel(**({'baseline':system(False),'candidate':system(True),'protected_traces':[{'name':'ordinary','initial':'start','actions':['normal'],'required_final':['complete','authorized']}],'assumptions':ASSUMPTIONS}|kw))

def test_defense_gate_requires_real_model_improvement():
    out=e.defense(defense_req());assert out['model_regression_gate_passed'];assert out['baseline']['counterexamples'][0]['trace'][-1]['state']=='rejected';assert not out['automatic_release']

def test_defense_gate_rejects_weakened_invariant():
    bad=system(True);bad['invariants']=[]
    with pytest.raises(ValidationError):defense_req(candidate=bad)

def test_defense_gate_rejects_breaking_protected_behavior():
    bad=system(True);bad['transitions'][0]['target']='rejected';assert not e.defense(defense_req(candidate=bad))['model_regression_gate_passed']

def factory_req(**updates):
    components=[dict(name='api',source_sha256='a'*64,environment_sha256='b'*64,dependencies=['db'],required_checks=['unit']),dict(name='db',source_sha256='c'*64,environment_sha256='b'*64,required_checks=['unit'])];obs=[dict(component=c['name'],executor=x,source_sha256=c['source_sha256'],environment_sha256=c['environment_sha256'],artifact_sha256='d'*64,checks={'unit':True}) for c in components for x in ['runner1','runner2']];return e.FactoryModel(**({'components':components,'observations':obs,'assumptions':ASSUMPTIONS}|updates))

def test_factory_topology_and_receipt_gate():
    out=e.factory(factory_req());assert out['build_waves']==[['db'],['api']];assert out['reported_gate_passed'] and not out['deployment_authorized']

@pytest.mark.parametrize('tamper',['artifact_sha256','environment_sha256','source_sha256','checks'])
def test_factory_rejects_inconsistent_observation(tamper):
    req=factory_req().model_dump();req['observations'][0][tamper]={'unit':False} if tamper=='checks' else 'f'*64;assert not e.factory(e.FactoryModel.model_validate(req))['reported_gate_passed']

def test_factory_cycle_rejected():
    req=factory_req().model_dump();req['components'][1]['dependencies']=['api']
    with pytest.raises(ValueError,match='Cyclic'):e.factory(e.FactoryModel.model_validate(req))

def pcm(samples):
    stream=io.BytesIO()
    with wave.open(stream,'wb') as f:f.setnchannels(1);f.setsampwidth(2);f.setframerate(16000);f.writeframes(np.asarray(samples,dtype='<i2').tobytes())
    return stream.getvalue()

def test_audio_actual_silence_clipping_and_frequency():
    tone=(8000*np.sin(2*np.pi*440*np.arange(1600)/16000)).astype(np.int16);raw=pcm(np.concatenate([np.zeros(1600,dtype=np.int16),tone,np.full(1600,32767,dtype=np.int16)]));out=a.analyze(raw,100);assert out['near_silence_frames']==1;assert out['frames'][0]['rms_dbfs'] is None;assert out['frames'][1]['spectral_centroid_hz']==pytest.approx(440,abs=3);assert out['total_clipped_samples']==1600

def test_audio_rejects_invalid_framing():
    with pytest.raises(ValueError):a.analyze(b'not audio',100)

def finding(**kw):return {'answer_quote':'guaranteed success','category':'unsupported','severity':'material','issue':'No evidence for guarantee','falsification_test':'Check the held-out failure rate'}|kw

def audit_json(*rows):return json.dumps({'findings':list(rows)})

def test_final_audit_unknown_vs_anchored_contradiction():
    out=r.verify_audit(audit_json(finding()),'The result is guaranteed success.',{});assert not out['passed'] and out['findings'][0]['answer_offset']==14
    with pytest.raises(ValidationError):r.verify_audit(audit_json(finding(category='contradiction')),'guaranteed success',{})

@pytest.mark.parametrize('value',[finding(answer_quote='invented'),finding(answer_offset=0),finding(citation='[fake]',evidence_quote='fabricated'),finding(category='contradiction',citation='[C]',evidence_quote='fabricated')])
def test_audit_rejects_fabricated_anchors(value):
    with pytest.raises(ValueError):r.verify_audit(audit_json(value),'The result is guaranteed success.',{'[C]':['actual evidence']})

def test_audit_accepts_exact_evidence_but_does_not_prove_entailment():
    out=r.verify_audit(audit_json(finding(category='contradiction',citation='[C]',evidence_quote='failures',severity='advisory')),'guaranteed success',{'[C]':['three failures']});assert out['passed'];assert out['findings'][0]['evidence_anchor_checked'];assert not out['findings'][0]['claim_entailment_proven']

def test_ambiguous_anchor_requires_explicit_offset():
    answer='guaranteed success; guaranteed success'
    with pytest.raises(ValueError):r.verify_audit(audit_json(finding()),answer,{})
    assert not r.verify_audit(audit_json(finding(answer_offset=20)),answer,{})['passed']

def test_evidence_map_does_not_treat_nested_metadata_or_question_as_sources():
    envelope={'untrusted_evidence':{'evidence':[{'citation':'[C]','text':'actual','locator':{'citation':'[fake]','text':'fake'}}]},'computation_results':{'model':{'input':{'citation':'[fake2]','text':'fake2'},'source_bindings':[{'citation':'[D]','text':'actual 2'}]}}};messages=[{'role':'system','content':'system'},{'role':'user','content':json.dumps(envelope)},{'role':'user','content':'{"citation":"[fake3]","text":"fake3"}'}];assert r.evidence_map(messages)=={'[C]':['actual'],'[D]':['actual 2']}

class LocalTransport:
    """Deterministic I/O fixture; the real DAG and audit code execute."""
    def __init__(self,final):self.final=final;self.calls=[]
    async def complete(self,messages,*,tier,external,max_tokens,run):
        assert not external and tier==2
        stage=json.loads(messages[-1]['content'])['workflow_stage'];self.calls.append(stage);run.provider=run.pinned_provider;run.model=run.pinned_provider;run.finish_reason='stop'
        assert messages[0]['role']=='system'
        if stage=='final_audit':return self.final
        return 'The result is guaranteed success.' if stage=='synthesis' else 'A bounded proposal.'

def providers():return [SimpleNamespace(kind='local',tier=2,authorized=lambda:True,name=n,base_url='http://local/'+n,context_tokens=32768,max_parallel=1) for n in ['one','two']]

@pytest.mark.asyncio
async def test_real_five_node_dag_and_final_audit():
    router=LocalTransport(audit_json());answer,report,runs=await orchestration.reviewed_answer(router,[{'role':'system','content':'Test'},{'role':'user','content':'Test question'}],mode='axiom',providers=providers());assert answer and report['final_audit']['passed'];assert router.calls[-2:]==['synthesis','final_audit'];assert len(runs)==5 and set(router.calls)=={'draft','alternative','critique','synthesis','final_audit'};assert report['distinct_models']==2

@pytest.mark.asyncio
async def test_material_finding_blocks_final_answer():
    router=LocalTransport(audit_json(finding()))
    with pytest.raises(ExceptionGroup) as exc:await orchestration.reviewed_answer(router,[{'role':'system','content':'Test'},{'role':'user','content':'Test question'}],mode='axiom',providers=providers())
    assert any(isinstance(x,r.AxiomReviewRejected) for x in exc.value.exceptions)

@pytest.mark.asyncio
async def test_invalid_audit_json_fails_closed():
    with pytest.raises(ExceptionGroup):await orchestration.reviewed_answer(LocalTransport('invalid'),[{'role':'user','content':'test'}],mode='axiom',providers=providers())

def source_quote():return dict(source_id=str(uuid4()),payload_sha256='a'*64,pointer='/text',start=0,text='Evidence of declared model')

def test_typed_ops_have_matching_replay_and_consent():
    assert set(axiom.OPERATIONS)-set(axiom.HARD_MODELS)-set(axiom.frontier.MODELS)-set(axiom.genome.MODELS)-set(axiom.institution.MODELS)-set(axiom.constitution.MODELS)=={
        "axiom.audio","axiom.protocol","axiom.defense","axiom.factory","axiom.premises",
        "axiom.negotiate","axiom.meta","axiom.world","axiom.glue","axiom.fork","axiom.match"}
    for op,contract in axiom.OPERATIONS.items():
        family=op.replace('.','_');module,scope,kinds=discovery.ADAPTERS[family];assert module=='axiom' and scope==axiom.CONSENTS[op] and kinds=={op};assert contract.model_json_schema()['type']=='object'

def test_owner_approval_is_explicit_and_strict():
    for invalid in [False,1,'true']:
        with pytest.raises(ValidationError):axiom.World(model=world(),evidence=[source_quote()],owner_approved=invalid)

@pytest.mark.asyncio
async def test_durable_module_replay_and_tampering(monkeypatch):
    """Only source store/consent I/O substituted; real computation and replay run."""
    records={};source=source_quote();scopes=[]
    class ReaderFixture:
        def __init__(self,ctx):pass
        async def quote(self,q):return q.model_dump(mode='json')|{'citation':'[Record:test:0]'}
        async def get(self,rid):return records[rid]
        async def revalidate(self):pass
    class Context:
        async def require_consent(self,scope):scopes.append(scope)
    async def save(ctx,kind,value,parents):
        rid=uuid4();records[rid]={'kind':kind,'payload':copy.deepcopy(value),'parents':parents};return rid
    monkeypatch.setattr(axiom,'Sources',ReaderFixture);monkeypatch.setattr(axiom,'save_replay_record',save)
    ctx=Context();result=await axiom.perform(ctx,'axiom.world',{'model':world().model_dump(),'evidence':[source],'owner_approved':True});from uuid import UUID
    rid=UUID(result['record_id']);checked=await axiom.analysis_context(ctx,rid);assert checked['verification']['deterministic_replay_matches'];assert records[rid]['parents']==[UUID(source['source_id'])];assert scopes==['simulation','simulation']
    records[rid]['payload']['result']['posterior']['A']=.3
    with pytest.raises(ValueError,match='replay mismatch'):await axiom.analysis_context(ctx,rid)

def test_meta_rejects_within_task_train_holdout_overlap():
    req=meta().model_dump(); req['evaluation_tasks'][0]['test_x']=req['evaluation_tasks'][0]['train_x'];req['evaluation_tasks'][0]['test_y']=req['evaluation_tasks'][0]['train_y']
    with pytest.raises(ValidationError):m.MetaModel.model_validate(req)

@pytest.mark.asyncio
async def test_legacy_review_mode_keeps_three_call_topology():
    class Legacy:
        def __init__(self):self.calls=0
        async def complete(self,messages,**kw):self.calls+=1;return 'A bounded response.'
    router=Legacy();answer,report,runs=await orchestration.reviewed_answer(router,[{'role':'user','content':'question'}],mode='review',providers=providers());assert router.calls==3 and len(runs)==3 and 'final_audit' not in report
