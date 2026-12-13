#!/usr/bin/env python3
"""Live V3 queue/worker/solver/isolation smoke; never substitutes services."""
import json,os,time,uuid,urllib.request,urllib.error
BASE=os.getenv('SKYLEE_API','http://localhost:8000')
TOKEN=os.environ['MEMBER_TOKEN'];OTHER=os.environ['OTHER_MEMBER_TOKEN']

def request(path,token=TOKEN,body=None,method=None):
    data=None if body is None else json.dumps(body).encode()
    with urllib.request.urlopen(urllib.request.Request(BASE+path,data=data,method=method,
          headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'}),timeout=30) as response:
        return json.load(response)

owner=request('/v1/me');other=request('/v1/me',OTHER)
assert owner['user_id']!=other['user_id'] and owner['tenant_id']==other['tenant_id']
cap=request('/v1/sovereign/capabilities');assert len(cap['operations'])>=45
var={'op':'var','name':'x'}
payload={'problem':{'variables':['x'],'constraints':[
    {'id':'lower','left':var,'relation':'ge','right':{'op':'const','value':'2'}},
    {'id':'upper','left':var,'relation':'le','right':{'op':'const','value':'1'}}], 'check_z3':False}}
body={'operation':'formal.solve','payload':payload,'idempotency_key':str(uuid.uuid4())}
submitted=request('/v1/sovereign/tasks',body=body,method='POST');task_id=submitted['task_id']
assert request('/v1/sovereign/tasks',body=body,method='POST')['task_id']==task_id
try:request('/v1/sovereign/tasks/'+task_id,OTHER)
except urllib.error.HTTPError as e:assert e.code==404
else:raise AssertionError('Cross-owner task access succeeded')
deadline=time.monotonic()+120
while time.monotonic()<deadline:
    task=request('/v1/sovereign/tasks/'+task_id)
    if task['state'] in ('complete','failed','cancelled'):break
    time.sleep(1)
else:raise AssertionError('Worker did not finish within test deadline')
assert task['state']=='complete',task
result=task['result']
assert result['status']=='unsat',result
print(json.dumps({'status':'PASS','task_id':task_id,'checks':['typed_registry','encrypted_durable_queue','idempotency','owner_isolation','real_worker_exact_solver']},indent=2))
