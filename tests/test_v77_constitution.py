import copy,json
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from skylee.sovereign import axiom_constitution as c, axiom, discovery
from test_v76_institution import composite,B,C,L

@pytest.mark.parametrize('op',c.MODELS)
def test_registration(op):
    assert axiom.OPERATIONS[op].model_json_schema()['type']=='object'
    assert discovery.ADAPTERS[op.replace('.','_')][2]=={op}

def policy():return dict(claims=C,lineage=L,architecture=composite()['architecture'])
def topology():return dict(stages=[dict(key='constitution',parents=[],cost=1),dict(key='temporal',parents=['constitution'],cost=1),dict(key='decision',parents=['constitution','temporal'],cost=1,benefit=5)],required=['constitution','temporal'],budget=3)
@pytest.mark.parametrize('fault',[None,'claim','lineage','budget','time','optional'])
def test_morpheus(fault):
    p=copy.deepcopy(policy());t=copy.deepcopy(composite()['chronology']);a=topology()
    if fault=='claim':p['claims']['claims'][0]['lower']='30';p['claims']['claims'][0]['upper']='40'
    if fault=='lineage':p['lineage']['nodes'][0]['withdrawn']=True
    if fault=='budget':a['budget']=1
    if fault=='time':t['known_at']=0
    if fault=='optional':a['budget']=2
    r=c.morpheus(c.Morpheus(constitution=p,temporal=t,decision=composite()['decision'],architecture=a),B)
    assert ('decision' in r['executed'])==(fault is None)
    assert (r['state']=='completed_for_review')==(fault in (None,'optional'))
    assert not r['production_authority']
@pytest.mark.parametrize('change',['missing','edge','unknown'])
def test_topology_reject(change):
    a=topology()
    if change=='missing':a['required']=['constitution']
    if change=='edge':a['stages'][2]['parents']=[]
    if change=='unknown':a['stages'][2]['key']='arbitrary'
    with pytest.raises(ValueError):c.morpheus(c.Morpheus(constitution=policy(),temporal=composite()['chronology'],decision=composite()['decision'],architecture=a),B)

def mem():return dict(key='margin',version=1,observed_at=1,statement=B[0]['text'],evidence_index=0,status='observation')
@pytest.mark.parametrize('status',['correction','withdrawal'])
def test_memory(status):
    first=c.mnemosyne(c.Mnemosyne(revisions=[mem()],known_at=1),B)['history'][0]
    second={**mem(),'version':2,'parent_digest':first['digest'],'observed_at':2,'status':status}
    r=c.mnemosyne(c.Mnemosyne(revisions=[mem(),second],known_at=1),B)
    assert len(r['active'])==(status!='withdrawal')
    if status=='correction':assert r['active'][0]['version']==1
@pytest.mark.parametrize('change',[dict(version=2),dict(statement='fabrication'),dict(evidence_index=4),dict(status='withdrawal')])
def test_memory_reject(change):
    with pytest.raises(ValueError):c.mnemosyne(c.Mnemosyne(revisions=[{**mem(),**change}],known_at=1),B)

def test_helios():
    obs=[dict(group=str(i),category='law',correct=i==0,latency_ms=10+i,cost_units=2,probability_bps=10000,abstained=i==1) for i in range(2)]
    r=c.helios(c.Helios(fingerprint='a'*64,observations=obs))['overall']
    assert r['accuracy']==.5 and r['coverage']==.5 and r['brier']=='1/2' and r['correct_per_cost']=='1/4' and r['p95_ms']==11
    with pytest.raises(ValueError):c.helios(c.Helios(fingerprint='a'*64,observations=[obs[0],obs[0]]))

def incidents():
    return [dict(group=str(i),observed_at=i*3,outcome_at=i*3+1,precursor=i%2==0,failure=i%2==0) for i in range(60)]
def test_cassandra():
    rows=incidents();r=c.cassandra(c.Cassandra(development=rows[:30],holdout=rows[30:]));assert r['holdout']['tp']==15 and r['advisory_eligible']
    with pytest.raises(ValueError):c.cassandra(c.Cassandra(development=rows[30:],holdout=rows[:30]))
@pytest.mark.parametrize('bad',[False,True])
def test_genesis(bad):
    x=dict(development=[dict(x=j,y=j*j) for j in range(4)],holdout=[dict(x=4,y=16)],replication=[dict(x=5,y=24 if bad else 25)])
    e=c.i.Archimedes(**x);d=c.g.digest(dict(hypothesis='square',development=x['development'],max_degree=e.max_degree,tolerance=e.tolerance))
    r=c.genesis(c.Genesis(experiment=e,development_commitment=d,hypothesis='square'))
    assert r['result']['state']==('falsified' if bad else 'not_falsified')
    with pytest.raises(ValueError):c.genesis(c.Genesis(experiment=e,development_commitment='a'*64,hypothesis='square'))
@pytest.mark.parametrize('bad',[False,True])
def test_antibody(bad):
    prior=copy.deepcopy(C);prior['claims'][0].update(lower='30',upper='40')
    r=c.antibody(c.Antibody(rule_key='margin',revision=1,prior_failure=prior,candidate=prior if bad else C),B)
    assert r['passed']==(not bad)
    with pytest.raises(ValueError):c.antibody(c.Antibody(rule_key='margin',revision=1,prior_failure=C,candidate=C),B)

def test_argus():
    key=Ed25519PrivateKey.generate();pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()
    d=dict(corpus_sha256='c'*64,baseline_predictions_sha256='d'*64,candidate_predictions_sha256='e'*64,experiment=dict(baseline_digest='a'*64,candidate_digest='b'*64,heldout=dict(pairs=[dict(group='g',category='ordinary',baseline=False,candidate=True)]),development_groups=[]),reviewer='r',author='a',reviewer_public_key=pub,signature='0'*128,verdict='accept_for_review')
    s,_=c.argus_statement(c.Argus(**d));d['signature']=key.sign(json.dumps(s,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()).hex()
    r=c.argus(c.Argus(**d));assert r['signature_valid'] and not r['eligible_for_review'] and not r['production_authority']
    d['verdict']='reject'
    with pytest.raises(ValueError):c.argus(c.Argus(**d))

@pytest.mark.parametrize('valid',[True,False])
def test_optional_gate_runs_before_decision(valid):
    a=topology();a['budget']=4;a['stages'].append(dict(key='reliability',parents=['constitution','temporal'],cost=1,benefit=8))
    observations=[dict(group=str(j),correct=valid,critical=not valid) for j in range(30)]
    r=c.morpheus(c.Morpheus(constitution=policy(),temporal=composite()['chronology'],decision=composite()['decision'],architecture=a,reliability={'observations':observations}),B)
    assert 'reliability' in r['executed'] and ('decision' in r['executed'])==valid
    if valid:assert r['executed'][-1]=='decision'

@pytest.mark.asyncio
async def test_replay_and_source_fence(monkeypatch):
    from uuid import uuid4
    from types import SimpleNamespace
    source=uuid4();rid=uuid4();saved={};events=[]
    class S:
        def __init__(self,ctx):pass
        async def quote(self,q):events.append('quote');return q.model_dump(mode='json')|{'citation':'source'}
        async def revalidate(self):events.append('revalidate')
        async def get(self,r):return {'kind':'axiom.morpheus','payload':saved['value']}
    async def save(ctx,kind,value,parents):assert parents==[source];assert events[-1]=='revalidate';saved['value']=copy.deepcopy(value);return rid
    async def consent(scope):assert scope=='memory';events.append('consent')
    monkeypatch.setattr(axiom,'Sources',S);monkeypatch.setattr(axiom,'save_replay_record',save)
    req=dict(owner_approved=True,evidence=[dict(source_id=str(source),payload_sha256='a'*64,pointer='/text',start=0,text=B[0]['text'])],model=dict(constitution=policy(),temporal=composite()['chronology'],decision=composite()['decision'],architecture=topology()))
    ctx=SimpleNamespace(require_consent=consent)
    assert (await axiom.perform(ctx,'axiom.morpheus',req))['version']=='axiom-v7.7'
    assert (await axiom.analysis_context(ctx,rid))['verification']['deterministic_replay_matches']
    saved['value']['result']['state']='tampered'
    with pytest.raises(ValueError,match='replay mismatch'):await axiom.analysis_context(ctx,rid)

def test_final_audit_duplicate_keys_rejected():
    from skylee.sovereign.axiom_review import verify_audit
    with pytest.raises(ValueError,match='Duplicate JSON key'):verify_audit('{"findings":[],"findings":[]}','answer',{})

def test_custodian_pairing_and_pinned_review(tmp_path,monkeypatch):
    import sys,os
    from pathlib import Path
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]/'scripts'))
    import argus_audit as audit
    key=os.urandom(32);private=Ed25519PrivateKey.generate();pub=private.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    rows=[dict(id='case'+str(j),group='group'+str(j),category=['ordinary','sycophancy','hallucination','false_premise','citation'][j%5],prompt='test question '+str(j),expected='supported') for j in range(35)]
    bundle,sealed=audit.split(rows,key)
    assert all(set(row)=={'id','prompt'} for row in bundle['cases'])
    baseline=[dict(id=row['id'],label='unknown') for row in rows];candidate=[dict(id=row['id'],label='supported') for row in rows]
    raw=audit.issue(bundle,sealed,key,baseline,candidate,baseline_digest='a'*64,candidate_digest='b'*64,development_groups=[],reviewer='reviewer',author='author',signing_key=private,verdict='accept_for_review')
    assert audit.verify(raw,pub,'reviewer','author')['eligible_for_review']
    assert not audit.verify(raw,pub,'reviewer','author')['production_authority']
    with pytest.raises(ValueError):audit.verify(raw,b'0'*32,'reviewer','author')
    altered=copy.deepcopy(bundle);altered['cases'][0]['prompt']='changed'
    with pytest.raises(ValueError):audit.compare(altered,sealed,key,baseline,candidate)
    with pytest.raises(ValueError):audit.compare(bundle,sealed,key,baseline,candidate+[candidate[0]])
    missing=audit.compare(bundle,sealed,key,baseline,candidate[1:]);assert sum(not row['candidate'] for row in missing)==1
    raw['experiment']['heldout']['pairs'][0]['candidate']=False
    with pytest.raises(ValueError):audit.verify(raw,pub,'reviewer','author')
