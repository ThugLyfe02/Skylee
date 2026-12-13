#!/usr/bin/env python3
"""Real-stack smoke test, using synthetic data only."""
import urllib.request,urllib.error,urllib.parse,json,os,time,uuid
BASE=os.getenv('SKYLEE_API','http://localhost:8000');member=os.environ['MEMBER_TOKEN'];admin=os.environ['OPERATOR_TOKEN']
def request(path,token,body=None,method=None,mime='application/json',headers=None):
    data=json.dumps(body).encode() if isinstance(body,dict) else body
    req=urllib.request.Request(BASE+path,data=data,method=method,headers={'Authorization':'Bearer '+token,'Content-Type':mime,**(headers or {})})
    return urllib.request.urlopen(req,timeout=300)
def get(path,token,body=None,method=None):
    with request(path,token,body,method) as res:return json.load(res)
operator=get('/v1/me',admin);me=get('/v1/me',member);assert operator['admin'] and operator['tenant_id']==me['tenant_id'];assert operator['user_id']!=me['user_id']
sid=str(uuid.uuid4());get('/v1/telemetry/heartbeat?session_id='+sid,member,{'type':'heartbeat','active':True,'typing':False,'route':'chat'})
with request('/v1/files?session_id='+sid,member,b'The fictional facility is named Alder. Its emergency assembly point is Gate 7.',method='POST',mime='text/plain',headers={'X-Filename':'synthetic.txt'}) as res:fid=json.load(res)['file_id']
for _ in range(120):
    files=get('/v1/files',member)['files'];f=next(x for x in files if x['id']==fid)
    if f['state']=='ready':break
    if f['state']=='failed':raise RuntimeError('Ingestion failed')
    time.sleep(3)
else:raise RuntimeError('Ingestion did not become ready')
iid=None;done=False;out=[]
with request('/v1/chat/completions',member,{'model':'skylee','messages':[{'role':'user','content':'Based on the document, what is the assembly point?'}],'stream':True,'file_ids':[fid],'session_id':sid,'max_tokens':256}) as res:
    for line in res:
        if not line.startswith(b'data: '):continue
        raw=line[6:].strip()
        if raw==b'[DONE]':done=True;break
        x=json.loads(raw)
        if x.get('type')=='skylee.accepted':iid=x['interaction_id']
        if 'error' in x:raise RuntimeError(x['error'])
        if x.get('choices'):out.append(x['choices'][0]['delta'].get('content',''))
assert done and iid and ''.join(out), 'Expected complete real inference'
# An operator cannot inspect without a matching grant.
try:get(f'/v1/admin/interactions/{iid}?grant_id={uuid.uuid4()}&purpose=synthetic%20smoke%20test',admin);raise AssertionError('Unapproved inspection succeeded')
except urllib.error.HTTPError as e:assert e.code==403
G=get('/v1/inspection/grants',member,{'admin_id':operator['user_id'],'kind':'interaction','resource_id':iid,'minutes':5})['grant_id']
trace=get(f'/v1/admin/interactions/{iid}?grant_id={G}&purpose=synthetic%20smoke%20test',admin);assert trace['response']['delivered']==''.join(out);assert trace['retrieval']
get(f'/v1/inspection/grants/{G}',member,method='DELETE')
try:get(f'/v1/admin/interactions/{iid}?grant_id={G}&purpose=synthetic%20smoke%20test',admin);raise AssertionError('Revoked grant succeeded')
except urllib.error.HTTPError as e:assert e.code==403
get(f'/v1/interactions/{iid}/feedback',member,{'rating':-1})
print(json.dumps({'result':'PASS','interaction_id':iid,'file_id':fid,'retrieval_count':len(trace['retrieval']),'note':'Synthetic answer accuracy requires independent review.'},indent=2))
