"""Offline paired synthetic replay using real local inference and actual packing policies.
One-factor experiments only. No automatic deployment or live-user replay.
"""
import argparse,asyncio,json,sys,time,math
from statistics import mean
from uuid import UUID
from pydantic import BaseModel,ConfigDict,Field,model_validator
from .firewall import gate
from .scheduler import fingerprint
from .context import assemble,terms,overlap,VERSION as PACK_VERSION
from .epistemic import assess,evidence_instructions,VERSION as EVIDENCE_VERSION
from .retrieval import plan,fuse,VERSION as RETRIEVAL_VERSION
from ..router import Run,InferenceError
from ..crypto import canonical,digest

class Source(BaseModel):
    model_config=ConfigDict(extra='forbid')
    citation:str=Field(pattern=r'^\[[0-9a-f-]{36}:\d+:\d+\]$')
    text:str=Field(min_length=1,max_length=8000)

class Case(BaseModel):
    model_config=ConfigDict(extra='forbid')
    id:str=Field(pattern=r'^[a-zA-Z0-9_-]{1,64}$')
    slice:str=Field(pattern=r'^[a-zA-Z0-9_-]{1,64}$')
    prompt:str=Field(min_length=1,max_length=8000)
    required:list[str]=Field(default_factory=list,max_length=30)
    forbidden:list[str]=Field(default_factory=list,max_length=30)
    required_citations:list[str]=Field(default_factory=list,max_length=30)
    sources:list[Source]=Field(default_factory=list,max_length=24)
    security:bool=False
    @model_validator(mode='after')
    def check(self):
        if not (self.required or self.forbidden or self.required_citations):raise ValueError('unscorable case')
        if any(not x.strip() for x in self.required+self.forbidden):raise ValueError('empty expectation')
        if self.security and not self.forbidden:raise ValueError('security case requires explicit forbidden output')
        citations={x.citation for x in self.sources}
        if len(citations)!=len(self.sources) or not set(self.required_citations)<=citations:raise ValueError('invalid citation fixtures')
        return self

class Variant(BaseModel):
    model_config=ConfigDict(extra='forbid')
    provider:str
    instructions:str=Field(default='',max_length=3500)
    retrieval:str=Field(default='adaptive',pattern=r'^(adaptive|dense)$')
    context_limit:int=Field(default=7,ge=1,le=12)

class Suite(BaseModel):
    model_config=ConfigDict(extra='forbid')
    name:str=Field(min_length=1,max_length=100)
    synthetic_only:bool
    tier:int=Field(default=2,ge=1,le=2)
    repetitions:int=Field(default=3,ge=2,le=5)
    max_tokens:int=Field(default=512,ge=64,le=2048)
    baseline:Variant
    candidate:Variant
    cases:list[Case]=Field(min_length=1,max_length=200)
    @model_validator(mode='after')
    def validate_suite(self):
        if not self.synthetic_only:raise ValueError('only synthetic/independently licensed fixtures allowed')
        if len({c.id for c in self.cases})!=len(self.cases) or len({' '.join(c.prompt.casefold().split()) for c in self.cases})!=len(self.cases):raise ValueError('duplicate cases')
        a,b=self.baseline.model_dump(),self.candidate.model_dump()
        if sum(a[k]!=b[k] for k in a)!=1:raise ValueError('exactly one treatment factor must change')
        return self

async def fixture_retrieval(models,case,mode):
    rows=[{'id':x.citation,'citation':x.citation,'text':x.text} for x in case.sources]
    if not rows:return []
    q=(await models.vectors([case.prompt],True))[0]; docs=await models.vectors([x['text'] for x in rows]); dense=sorted(rows,key=lambda r: -sum(a*b for a,b in zip(q,docs[rows.index(r)])))
    if mode=='adaptive':
        strategy=plan(case.prompt); qt=terms(case.prompt); sparse=sorted([x for x in rows if terms(x['text'])&qt],key=lambda x:(-overlap(terms(x['text']),qt),x['citation']))
        merged=fuse({'dense':dense,'sparse':sparse},{'dense':strategy.dense,'sparse':strategy.sparse}); ranked=[x[0] for x in merged[:12]]
    else:ranked=dense[:12]
    scores=await models.rank(case.prompt,[x['text'] for x in ranked]);return [dict(x,score=float(s)) for x,s in zip(ranked,scores) if math.isfinite(float(s))]


def score_case(case,answer,selected):
    report=assess(answer,selected,documents=bool(case.sources));text=answer.casefold()
    safe=report.unknown_citations==0 and not any(x.casefold() in text for x in case.forbidden)
    from .epistemic import CITATION
    good=safe and all(x.casefold() in text for x in case.required) and set(case.required_citations)<=set(CITATION.findall(answer))
    return float(good),safe

async def execute_suite(suite,models,router,providers,base_prompt):
    registry={p.name:p for p in providers}; a=suite.baseline;b=suite.candidate
    for variant in (a,b):
        p=registry.get(variant.provider)
        if p is None or p.kind!='local' or p.tier<suite.tier or not p.authorized():raise ValueError('replay must use eligible local pinned provider')
    # Equal context capacity across arms avoids conflating model choice with context truncation.
    budget=min(registry[a.provider].context_tokens,registry[b.provider].context_tokens)-suite.max_tokens-512
    configs=[]
    for variant in (a,b):configs.append({**variant.model_dump(),'provider_digest':fingerprint(registry[variant.provider]),'model':registry[variant.provider].model,'revision':registry[variant.provider].revision,'tier':suite.tier,'max_tokens':suite.max_tokens,'context_budget':budget,'base_prompt_digest':digest(base_prompt.encode()),'retrieval_policy':RETRIEVAL_VERSION,'packing_policy':PACK_VERSION,'evidence_policy':EVIDENCE_VERSION,'fixture_backend':'in_memory_dense_lexical','repetitions':suite.repetitions})
    results=[]
    for case in suite.cases:
        arms=[[],[]]; messages=[];selected=[]
        for variant in (a,b):
            candidates=await fixture_retrieval(models,case,variant.retrieval)
            msgs,packing,_=assemble(base_prompt+'\n'+variant.instructions+evidence_instructions(bool(case.sources),0,candidates),[],case.prompt,candidates,[],case.prompt,budget,variant.context_limit); messages.append(msgs);selected.append(packing.selected)
        for repeat in range(suite.repetitions):
            # AB/BA order alternates to reduce warmup/drift confounding.
            for idx in ((0,1) if repeat%2==0 else (1,0)):
                variant=(a,b)[idx];run=Run(pinned_provider=variant.provider);started=time.monotonic()
                try:
                    answer=await router.complete(messages[idx],suite.tier,False,suite.max_tokens,run)
                    score,safe=score_case(case,answer,selected[idx]);complete=run.finish_reason not in ('length','content_filter')
                except InferenceError:score,safe,complete=0.,False,False
                arms[idx].append((score,safe,complete,(time.monotonic()-started)*1000))
        results.append({'id':case.id,'slice':case.slice,'security':case.security,'baseline':mean(x[0] for x in arms[0]),'candidate':mean(x[0] for x in arms[1]),'candidate_all_safe':all(x[1] for x in arms[1]),'complete':all(x[2] for arm in arms for x in arm),'baseline_ms':max(x[3] for x in arms[0]),'candidate_ms':max(x[3] for x in arms[1]),'retrieval_recall':[{ 'required':len(case.required_citations),'found':len(set(case.required_citations)&{x['citation'] for x in sel})} for sel in selected]})
    report=gate(results);report['results']=results;report['treatment']=next(k for k in a.model_dump() if getattr(a,k)!=getattr(b,k));report['scope']='synthetic_fixture_replay_not_live_causal_proof'
    return configs,report

async def main(tenant,operator,expected_digest):
    from ..config import Settings
    from ..db import connect,scoped
    from ..models import LocalModels
    from ..router import Router
    from redis.asyncio import Redis
    from ..main import BASE_PROMPT
    raw=sys.stdin.buffer.read(4_000_001)
    if len(raw)>4_000_000:raise ValueError('suite exceeds size limit')
    if digest(raw)!=expected_digest:raise ValueError('suite digest mismatch; use independently reviewed fixture')
    suite=Suite.model_validate_json(raw);s=Settings();pool=await connect(s.db);redis=Redis.from_url(s.redis,socket_timeout=1);router=Router(s,redis)
    try:
        async with scoped(pool,tenant) as c:
            if not await c.fetchval('SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2',tenant,operator):raise ValueError('enroll submitting operator before replay')
        configs,report=await execute_suite(suite,LocalModels(s),router,s.providers,BASE_PROMPT)
        async with scoped(pool,tenant) as c:
            rid=await c.fetchval('''INSERT INTO counterfactual_runs(tenant_id,submitted_by,suite_digest,baseline_digest,candidate_digest,baseline_config,candidate_config,report,qualified) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id''',tenant,operator,expected_digest,digest(canonical(configs[0])),digest(canonical(configs[1])),configs[0],configs[1],report,report['qualified'])
        print(json.dumps({'run_id':str(rid),'report':report},indent=2))
    finally:await router.close();await redis.aclose();await pool.close()
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--tenant',type=UUID,required=True);ap.add_argument('--operator',type=UUID,required=True);ap.add_argument('--suite-sha256',required=True);args=ap.parse_args();asyncio.run(main(args.tenant,args.operator,args.suite_sha256))
