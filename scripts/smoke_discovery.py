#!/usr/bin/env python3
"""Live V5 artifact/goal replay smoke with real owner-bound sources and workers.

Requires a running stack and distinct MEMBER_TOKEN/OTHER_MEMBER_TOKEN identities.
Use disposable development identities. No model inference or external dispatch
is performed by these operations. No service is substituted when unavailable.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from uuid import uuid4

BASE=os.getenv('SKYLEE_API','http://localhost:8000').rstrip('/')
TOKEN=os.environ['MEMBER_TOKEN']; OTHER=os.environ['OTHER_MEMBER_TOKEN']


def request(path,body=None,method=None,token=TOKEN,mime='application/json',headers=None):
    data=json.dumps(body).encode() if isinstance(body,dict) else body
    with urllib.request.urlopen(urllib.request.Request(BASE+path,data=data,method=method,
        headers={'Authorization':'Bearer '+token,'Content-Type':mime,**(headers or {})}),timeout=30) as response:
        return json.load(response)


def denied(path):
    try:request(path,token=OTHER)
    except urllib.error.HTTPError as error:
        if error.code==404:return
        raise
    raise AssertionError('Cross-owner access succeeded')


def job(operation,payload):
    body={'operation':operation,'payload':payload,'idempotency_key':str(uuid4())}
    task=request('/v1/sovereign/tasks',body,'POST'); identifier=task['task_id']
    replay=request('/v1/sovereign/tasks',body,'POST')
    assert replay['task_id']==identifier
    denied('/v1/sovereign/tasks/'+identifier)
    deadline=time.monotonic()+180
    while time.monotonic()<deadline:
        task=request('/v1/sovereign/tasks/'+identifier)
        if task['state']=='complete':return task['result']
        if task['state'] in ('failed','cancelled'):raise RuntimeError(str(task))
        time.sleep(1)
    raise TimeoutError('Durable workflow deadline exceeded')


def main():
    owner=request('/v1/me'); other=request('/v1/me',token=OTHER)
    assert owner['tenant_id']==other['tenant_id'] and owner['user_id']!=other['user_id']
    catalog=request('/v1/sovereign/capabilities')
    assert catalog['version'] in {'5.0','6.0'} and len(catalog['operations'])>=141
    prior={c['scope']:c['enabled'] for c in request('/v1/sovereign/consents')['consents']}
    enabled=[]; file_id=None
    try:
        for scope in ('memory','artifact_execution'):
            if not prior.get(scope):
                request('/v1/sovereign/consents/'+scope,{'enabled':True,'acknowledged':True},'PUT');enabled.append(scope)
        text=b'Synthetic reviewed model. Revenue and cost use the same declared unit. The owner chose the fast action in a one-step example. These are test assumptions, not observed business facts.\n'
        uploaded=request('/v1/files',text,'POST',mime='text/plain',headers={'X-Filename':'skylee-v5-smoke.txt'});file_id=uploaded['file_id']
        deadline=time.monotonic()+180
        while time.monotonic()<deadline:
            row=next(x for x in request('/v1/files')['files'] if x['id']==file_id)
            if row['state']=='ready':break
            if row['state']=='failed':raise RuntimeError('Synthetic source parsing failed')
            time.sleep(1)
        else:raise TimeoutError('Source ingestion deadline exceeded')
        source=request('/v1/sovereign/records/'+file_id); denied('/v1/sovereign/records/'+file_id)
        quote={'source_id':file_id,'payload_sha256':source['payload_sha256'],'pointer':'/text','start':0,'text':source['payload']['text']}
        compiled=job('artifact.compile',{'title':'V5 live arithmetic smoke','inputs':[
            {'name':'revenue','label':'Revenue','minimum':100,'maximum':5000,'initial':1000,'unit':'units','assumption':'Synthetic reviewed revenue range.'},
            {'name':'cost','label':'Cost','minimum':0,'maximum':4000,'initial':600,'unit':'units','assumption':'Synthetic reviewed cost range.'}],
            'outputs':[{'name':'margin','label':'Margin','expression':'revenue-cost','unit':'units'}],
            'assumptions':['Revenue and cost use the same synthetic unit; no real forecast.'],'source_quotes':[quote],'owner_approved':True})
        artifact=compiled['artifacts'][0]; raw=base64.b64decode(artifact['content_base64'],validate=True)
        assert len(raw)==artifact['bytes'] and hashlib.sha256(raw).hexdigest()==artifact['sha256']
        evaluated=job('artifact.evaluate',{'artifact_id':compiled['record_id'],'artifact_sha256':compiled['artifact_sha256'],'values':{'revenue':1200,'cost':500}})
        assert evaluated['result']['outputs']['margin']==700
        exported=job('artifact.export',{'artifact_id':compiled['record_id'],'artifact_sha256':compiled['artifact_sha256'],'values':{'revenue':1200,'cost':500},'formats':['json']})
        assert json.loads(base64.b64decode(exported['artifacts'][0]['content_base64']))['scenario']==evaluated['result']
        defined=job('goal.define',{'states':['start','done'],'terminal_states':['done'],
            'transitions':[{'state':'start','action':'fast','next_states':{'done':1}},{'state':'start','action':'careful','next_states':{'done':1}}],
            'goals':[{'id':'speed','description':'Synthetic speed preference','prior':0.5,'rewards':[1,0]},
                     {'id':'review','description':'Synthetic review preference','prior':0.5,'rewards':[0,1]}],
            'horizon':1,'source_quotes':[quote],'owner_approved':True,'modeling_assumptions':'Finite synthetic one-step choice model with declared rewards and noise.'})
        inferred=job('goal.infer',{'model_id':defined['record_id'],'model_sha256':defined['model_sha256'],
            'observations':[{'episode_id':str(uuid4()),'step':0,'state':'start','action':'fast','observed_at':datetime.now(timezone.utc).isoformat(),'evidence':quote}],
            'next_state':'start','owner_confirmed_observations':True})
        probabilities={x['goal']:x['probability'] for x in inferred['result']['posterior']}
        assert probabilities['speed']>probabilities['review'] and not inferred['result']['true_personal_intent_established']
        print(json.dumps({'status':'PASS','operations_checked':5,'checks':['real_source_ingestion','owner_isolation','durable_worker','idempotency','artifact_hash','arithmetic_replay','goal_posterior'],
                          'external_dispatch':False,'inference_calls':0},indent=2))
    finally:
        if file_id:request('/v1/files/'+file_id,method='DELETE')
        for scope in enabled:request('/v1/sovereign/consents/'+scope,{'enabled':False,'acknowledged':False},'PUT')


if __name__=='__main__':main()
