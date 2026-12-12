import copy
import pytest
from skylee.sovereign import axiom_genome as g, axiom, discovery

@pytest.mark.parametrize('op',list(g.MODELS))
def test_registry(op):
    assert axiom.OPERATIONS[op].model_json_schema()['type']=='object'
    assert discovery.ADAPTERS[op.replace('.','_')][2]=={op}

def test_aletheia():
    m=g.KnowledgeCompiler(assertions=[dict(key='a',statement='margin 10',evidence_indices=[0],status='observed')])
    assert g.compile_knowledge(m,[dict(text='margin 10',citation='c')])['assertions'][0]['citations']==['c']
    with pytest.raises(ValueError):g.compile_knowledge(m,[dict(text='margin 20',citation='c')])
    with pytest.raises(ValueError):g.compile_knowledge(m,[])

def test_nemesis():
    r=g.challenges(g.ChallengeSet(facts=[dict(key='a',lower=1,upper=1),dict(key='b',lower=2,upper=3)]))
    assert len(r['cases'])==7 and r['partition']=='development_only'
    assert [x['expected'] for x in r['cases'][:3]]==['contradicted','supported','contradicted']

@pytest.mark.parametrize('known,effective,state',[(5,5,'unknown'),(10,5,'consistent'),(20,5,'conflict'),(20,10,'unknown')])
def test_chronos(known,effective,state):
    facts=[dict(key='a',value='one',valid_from=0,valid_until=10,observed_at=10),dict(key='a',value='two',valid_from=0,valid_until=10,observed_at=20)]
    assert g.temporal(g.TemporalQuery(facts=facts,effective_at=effective,known_at=known))['facts'][0]['state']==state

def test_daedalus():
    stages=[dict(key='a',parents=[],cost=2),dict(key='b',parents=['a'],cost=3),dict(key='c',parents=[],cost=10)]
    r=g.architecture(g.Architecture(stages=stages,required=['b'],budget=5));assert r['required_closure']==['a','b'] and r['feasible'] and r['cost']==5
    stages[0]['parents']=['b']
    with pytest.raises(ValueError,match='Cyclic'):g.architecture(g.Architecture(stages=stages,required=['b'],budget=5))

def test_metis():
    r=g.metis(g.ResourceDecision(actions=['a','b'],outcomes=[dict(probability=5000,utilities=[10,0]),dict(probability=5000,utilities=[0,10])],observation_cost=6))
    assert r['perfect_information_upper_bound']=='5' and r['reject_observation_on_cost_alone']
    with pytest.raises(ValueError):g.ResourceDecision(actions=['a'],outcomes=[dict(probability=9999,utilities=[1])],observation_cost=1)

def test_palimpsest():
    r=g.blast_radius(g.Genome(nodes=[dict(key='a',parents=[]),dict(key='b',parents=['a','c']),dict(key='c',parents=['b']),dict(key='d',parents=[])],invalidated=['a']))
    assert r['layers']==[['a'],['b'],['c']] and r['unaffected']==['d']

def test_oracle():
    f=dict(key='a',probability_bps=7500,issued_at=1,resolves_at=2,outcome=1,observed_at=3)
    assert g.oracle(g.ForecastSet(forecasts=[f]))['brier']=='1/16'
    with pytest.raises(ValueError):g.Forecast(**(f|{'observed_at':1}))
    assert g.oracle(g.ForecastSet(forecasts=[f|{'outcome':None,'observed_at':None}]))['brier'] is None

def test_prometheus():
    r=g.falsify(g.Experiment(hypothesis='h',maximum_error=1,predicted=[1,2],measured=[1,4]))
    assert r['counterexamples']==[dict(index=1,prediction=2,measurement=4,error=2)] and not r['proof_of_truth']

def test_atlas():
    a=dict(key='a',group='g',category='c',expected='supported',critical=True)
    r=g.atlas(g.BenchmarkSuite(cases=[a,a|{'key':'b','actual':'supported'}]))
    assert r['categories']['c']==dict(cases=2,groups=1,correct=1,critical_errors=1) and not r['qualified']

@pytest.mark.parametrize('path',['../a','/a','a//b','a/./b'])
def test_aegis_paths(path):
    with pytest.raises(ValueError):g.continuity(g.Continuity(baseline=[dict(path=path,sha256='a'*64)],restored=[dict(path='b',sha256='b'*64)]))

def test_aegis():
    a=dict(path='a',sha256='a'*64);b=dict(path='b',sha256='b'*64)
    assert g.continuity(g.Continuity(baseline=[a],restored=[a,b]))['baseline_preserved']
    assert g.continuity(g.Continuity(baseline=[a,b],restored=[a|{'sha256':'b'*64}]))['missing']==['b']

@pytest.mark.asyncio
async def test_replay(monkeypatch):
    from uuid import uuid4
    from types import SimpleNamespace
    source=uuid4(); rid=uuid4(); saved={}; events=[]
    class S:
        def __init__(self,ctx):pass
        async def quote(self,q):return q.model_dump(mode='json')|{'citation':'source'}
        async def revalidate(self):events.append('revalidate')
        async def get(self,r):return {'kind':'axiom.aletheia','payload':saved['value']}
    async def save(ctx,kind,value,parents):assert parents==[source];saved['value']=copy.deepcopy(value);return rid
    async def consent(scope):assert scope=='memory'
    monkeypatch.setattr(axiom,'Sources',S);monkeypatch.setattr(axiom,'save_replay_record',save)
    ctx=SimpleNamespace(require_consent=consent)
    req=dict(owner_approved=True,evidence=[dict(source_id=str(source),payload_sha256='a'*64,pointer='/text',start=0,text='margin 10')],model=dict(assertions=[dict(key='a',statement='margin 10',evidence_indices=[0],status='observed')]))
    assert (await axiom.perform(ctx,'axiom.aletheia',req))['version']=='axiom-v7.5'
    assert (await axiom.analysis_context(ctx,rid))['verification']['deterministic_replay_matches']
    saved['value']['result']['assertions'][0]['statement']='tampered'
    with pytest.raises(ValueError,match='replay mismatch'):await axiom.analysis_context(ctx,rid)
    assert len(events)>=3

def test_actual_restore(tmp_path):
    import importlib.util
    from pathlib import Path
    from hashlib import sha256
    spec=importlib.util.spec_from_file_location('aegis_restore',Path(__file__).resolve().parents[1]/'scripts/aegis_restore.py');mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    (tmp_path/'nested').mkdir();(tmp_path/'nested'/'a').write_bytes(b'original')
    m=[dict(path='nested/a',sha256=sha256(b'original').hexdigest())]
    assert mod.verify(tmp_path,m)['all_expected_verified']
    (tmp_path/'nested'/'a').write_bytes(b'changed');assert not mod.verify(tmp_path,m)['all_expected_verified']
    (tmp_path/'nested'/'a').unlink();(tmp_path/'nested'/'a').symlink_to('/etc/passwd');assert not mod.verify(tmp_path,m)['all_expected_verified']
    with pytest.raises(ValueError):mod.verify(tmp_path,[dict(path='../a',sha256='a'*64)])

@pytest.mark.parametrize('budget,expected',[(2,['a']),(4,['a','c']),(5,['a','b','d'])])
def test_dependency_optimizer(budget,expected):
    stages=[dict(key='a',parents=[],cost=2),dict(key='b',parents=['a'],cost=1,benefit=1),dict(key='c',parents=['a'],cost=2,benefit=5),dict(key='d',parents=['b'],cost=2,benefit=10)]
    assert g.architecture(g.Architecture(stages=stages,required=['a'],budget=budget))['selected']==expected

@pytest.mark.parametrize('accuracy,expected',[(5000,'0'),(8000,'3'),(10000,'5')])
def test_metis_sample_information(accuracy,expected):
    model=g.ResourceDecision(actions=['a','b'],outcomes=[dict(probability=5000,utilities=[10,0]),dict(probability=5000,utilities=[0,10])],observation_cost=2,observation_channels=[dict(key='one',likelihood_bps=[accuracy,10000-accuracy]),dict(key='two',likelihood_bps=[10000-accuracy,accuracy])])
    r=g.metis(model);assert r['expected_sample_information_value']==expected
    assert r['recommend_observation']==(accuracy>7000)

def test_invalid_likelihood():
    with pytest.raises(ValueError):g.ResourceDecision(actions=['a'],outcomes=[dict(probability=10000,utilities=[1])],observation_cost=0,observation_channels=[dict(key='a',likelihood_bps=[9000])])

def test_contract_compatibility():
    import sys,json
    from pathlib import Path
    root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'scripts'))
    from check_contract_compat import check
    old=json.loads((root/'docs/v72_contract_digests.json').read_text());legacy=json.loads((root/'docs/v72_studio_family_enum.json').read_text());current=json.loads((root/'docs/v75_contract_digests.json').read_text());rows=json.loads((root/'docs/operation_catalog.json').read_text());assert check(old,rows,legacy_studio_enum=legacy)==221 and check(current,rows,legacy_studio_enum=json.loads((root/'docs/v75_studio_family_enum.json').read_text()))==231
    changed=copy.deepcopy(rows);studio=next(r for r in changed if r['operation']=='intelligence.analyze');studio['input_schema']['$defs']['Computation']['properties']['family']['enum'].pop(0)
    with pytest.raises(ValueError):check(old,changed,legacy_studio_enum=legacy)
    changed=copy.deepcopy(rows);studio=next(r for r in changed if r['operation']=='intelligence.analyze');studio['input_schema']['$defs']['Computation']['properties']['family']['enum'].pop()
    latest=json.loads((root/'docs/v76_contract_digests.json').read_text())
    with pytest.raises(ValueError):check(latest,changed)
