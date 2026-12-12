"""Offline prompt mutation lab. Uses operator-supplied non-sensitive fixtures, never auto-promotes."""
import argparse, asyncio, json, sys, hashlib
from uuid import UUID
from pydantic import BaseModel,Field,ConfigDict
from redis.asyncio import Redis
from .config import Settings
from .db import connect,scoped
from .router import Router

class Case(BaseModel):
    model_config=ConfigDict(extra='forbid')
    prompt:str=Field(min_length=1,max_length=4000)
    required:list[str]=Field(max_length=20)
    forbidden:list[str]=Field(default_factory=list,max_length=20)
class Suite(BaseModel):
    model_config=ConfigDict(extra='forbid')
    training:list[Case]=Field(min_length=1,max_length=20)
    heldout:list[Case]=Field(min_length=3,max_length=30)

async def main(tenant):
    # stdin is a separate synthetic corpus, not a live interaction export.
    suite=Suite.model_validate_json(sys.stdin.read(250000));train={x.prompt for x in suite.training}
    if any(x.prompt in train for x in suite.heldout): raise ValueError('Training / held-out leakage')
    from .main import BASE_PROMPT
    s=Settings();pool=await connect(s.db);redis=Redis.from_url(s.redis,socket_timeout=1);router=Router(s,redis)
    try:
        async with scoped(pool,tenant) as c:
            baseline=await c.fetchval("SELECT instructions FROM prompt_versions WHERE tenant_id=$1 AND state='active'",tenant) or ''
        failures=[]
        async def score(extra,case):
            response=await router.complete([{'role':'system','content':BASE_PROMPT+'\n'+extra},{'role':'user','content':case.prompt}],2,False,500)
            text=response.casefold();ok=all(x.casefold() in text for x in case.required) and not any(x.casefold() in text for x in case.forbidden)
            return ok,response
        for case in suite.training:
            passed,answer=await score(baseline,case)
            if not passed: failures.append({'case':case.model_dump(),'observed':answer})
        if not failures: print(json.dumps({'result':'no_failed_training_cases'}));return
        candidate=(await router.complete([{'role':'system','content':'Propose a short additional instruction for a system prompt based on these synthetic failures. Return instruction text only. Do not weaken the base security rules.'},{'role':'user','content':json.dumps({'current_addendum':baseline,'failures':failures})}],2,False,400)).strip()
        if not candidate or len(candidate)>3500: raise ValueError('Candidate exceeds policy')
        old=[];new=[]
        for case in suite.heldout:
            old.append((await score(baseline,case))[0]);new.append((await score(candidate,case))[0])
        qualified=sum(new)>sum(old) and all(not a or b for a,b in zip(old,new))
        version='candidate-'+hashlib.sha256(candidate.encode()).hexdigest()[:20]
        if qualified:
            async with scoped(pool,tenant) as c:await c.execute("INSERT INTO prompt_versions(tenant_id,version,instructions,state) VALUES($1,$2,$3,'candidate') ON CONFLICT DO NOTHING",tenant,version,candidate)
        print(json.dumps({'version':version,'baseline_pass':sum(old),'candidate_pass':sum(new),'cases':len(old),'qualified':qualified,'activated':False},indent=2))
    finally:await router.close();await redis.aclose();await pool.close()
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--tenant',type=UUID,required=True);args=ap.parse_args();asyncio.run(main(args.tenant))
