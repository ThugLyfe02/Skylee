#!/usr/bin/env python3
"""Real-stack checks. Requires a running v2 deployment and separate member/operator tokens.
The prompts and documents are synthetic; no mocked providers or databases are used.
"""
import urllib.request,urllib.error,urllib.parse,json,os,time
BASE=os.getenv('SKYLEE_API','http://localhost:8000');member=os.environ['MEMBER_TOKEN'];admin=os.environ['OPERATOR_TOKEN']
def request(path,token,body=None,method=None,mime='application/json',headers=None):
    data=json.dumps(body).encode() if isinstance(body,dict) else body
    return urllib.request.urlopen(urllib.request.Request(BASE+path,data=data,method=method,headers={'Authorization':'Bearer '+token,'Content-Type':mime,**(headers or {})}),timeout=300)
def get(path,token,body=None,method=None):
    with request(path,token,body,method) as res:return json.load(res)
def expect_denied(path,token,codes):
    try:get(path,token)
    except urllib.error.HTTPError as exc:assert exc.code in codes;return
    raise AssertionError('Unauthorized access succeeded')
me=get('/v1/me',member);op=get('/v1/me',admin);assert me['tenant_id']==op['tenant_id'] and me['user_id']!=op['user_id'] and op['admin'] and not me['admin']
files=[];iid=None
try:
    for status in ('open','closed'):
        text=f"As of 2025-01-01, facility's status was {status}.\n"
        with request('/v1/files',member,text.encode(),method='POST',mime='text/plain',headers={'X-Filename':f'synthetic-{status}.txt'}) as res:files.append(json.load(res)['file_id'])
    for _ in range(120):
        states={x['id']:x['state'] for x in get('/v1/files',member)['files']}
        if any(states.get(x)=='failed' for x in files):raise RuntimeError('Synthetic ingestion failed')
        if all(states.get(x)=='ready' for x in files):break
        time.sleep(3)
    else:raise RuntimeError('Synthetic ingestion timed out')
    evidence=None;done=False
    with request('/v1/chat/completions',member,{'model':'skylee','messages':[{'role':'user','content':'What was the facility status as of 2025-01-01? Compare the two sources.'}],'stream':True,'file_ids':files,'max_tokens':256,'as_of':'2025-01-01'}) as res:
        for line in res:
            if not line.startswith(b'data: '):continue
            raw=line[6:].strip()
            if raw==b'[DONE]':done=True;break
            x=json.loads(raw)
            if x.get('type')=='skylee.accepted':iid=x['interaction_id']
            if x.get('type')=='skylee.evidence':evidence=x['evidence']
            if 'error' in x:raise RuntimeError(x['error'])
    assert done and iid and evidence,'Expected real completion and evidence report'
    assert evidence['conflicting_groups']>=1,'Expected temporal conflict detected'
    record=get('/v1/intelligence/interactions/'+iid,member);assert record['retrieval']['plan']['mode']=='temporal';assert record['packing']['input_units']<=record['packing']['budget_units'];assert record['diagnosis']['causal_status']=='observational_hypothesis'
    expect_denied('/v1/intelligence/interactions/'+iid,admin,{404})
    path='/v1/admin/intelligence/overview?purpose=synthetic%20intelligence%20smoke%20test'
    expect_denied(path,member,{403});overview=get(path,admin);assert overview['temporal_assertions']>=2
    print(json.dumps({'result':'PASS','interaction_id':iid,'evidence':evidence,'qualification_runs':len(overview['experiments'])},indent=2))
finally:
    if iid:
        try:get('/v1/interactions/'+iid,member,method='DELETE')
        except urllib.error.HTTPError:pass
    for fid in files:
        try:get('/v1/files/'+fid,member,method='DELETE')
        except urllib.error.HTTPError:pass
