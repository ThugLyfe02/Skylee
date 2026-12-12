"""Durable typed operation dispatcher; no user-defined code executes in this process."""
from __future__ import annotations
import asyncio
from types import SimpleNamespace
from datetime import datetime
from uuid import UUID, uuid4
from pydantic import ValidationError
from ..crypto import canonical,context,digest
from ..db import scoped,audit
from .common import from_state, LeaseLost

def registry():
    from . import learning,training,knowledge,documents,research,execution,formal,orchestration,security,controller
    from . import proof_loop,causal,private_exchange,threshold_vault,connectors,binary_intelligence,canary,twin,multilingual,insights
    from . import transition_systems,belief_design,interrogation,mechanism_design,jurisdiction
    from . import geometry,abstractions,structural,tensor_memory,immune
    from . import forensics,narrative,privacy_lab,bounty
    from . import goal_planning,trajectories,tournament,artifact_apps,markets
    from . import dialect,survival,spectral,conjectures,automata
    from . import probes,prior_art,chaos,hardware,structuring
    from . import governor,voice,spatial,consolidation,adaptive
    from . import royalties,portable,credentials,extraction_shield,compute_economics,axiom,axiom_live
    result={}
    for module in (learning,training,knowledge,documents,research,execution,formal,orchestration,security,controller,
                   proof_loop,causal,private_exchange,threshold_vault,connectors,binary_intelligence,canary,twin,multilingual,insights,
                   transition_systems,belief_design,interrogation,mechanism_design,jurisdiction,
                   geometry,abstractions,structural,tensor_memory,immune,forensics,narrative,privacy_lab,bounty,
                   goal_planning,trajectories,tournament,artifact_apps,markets,
                   dialect,survival,spectral,conjectures,automata,probes,prior_art,chaos,hardware,structuring,
                   governor,voice,spatial,consolidation,adaptive,royalties,portable,credentials,extraction_shield,compute_economics,axiom,axiom_live):
        for name,model in getattr(module,'OPERATIONS',{}).items():
            if name in result: raise RuntimeError('Duplicate operation: '+name)
            result[name]=(module,model,getattr(module,'CONSENTS',{}).get(name))
    return result

def catalog():
    return [{'operation':k,'consent':scope,'input_schema':model.model_json_schema(),
             'conditional_consents':getattr(module,'CONDITIONAL_CONSENTS',{}).get(k,{}),
             'execution':'durable_local_workflow'} for k,(module,model,scope) in sorted(registry().items())]

async def submit(s,p,operation,payload,idempotency_key):
    spec=registry().get(operation)
    if not spec: raise ValueError('Unknown operation')
    if operation in ('exchange.import_cohort','exchange.evaluate') and not getattr(s.settings,'crypto_jobs_enabled',False):
        raise PermissionError('Experimental encrypted evaluation requires an enrolled dedicated worker')
    data=spec[1].model_validate(payload).model_dump(mode='json')
    if len(canonical(data))>8*1024*1024: raise ValueError('Operation payload exceeds 8 MiB')
    ctx=from_state(s,p)
    if spec[2]: await ctx.require_consent(spec[2])
    # Composite workflows capture optional processing scopes when queued, so a
    # revoke/re-enable cycle cannot revive already admitted work under a new revision.
    dynamic=getattr(spec[0],'required_consents',None)
    if dynamic:
        for scope in dynamic(operation,data):
            if scope!=spec[2]:await ctx.require_consent(scope)
    rid=uuid4(); fingerprint=digest(canonical([operation,data])); key=UUID(str(idempotency_key))
    encrypted=await asyncio.to_thread(s.vault.seal,data,context(p.tenant,p.user,rid,'task-input'))
    async with scoped(s.pool,p.tenant) as db:
        await db.execute('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',str(p.tenant)+str(p.user))
        old=await db.fetchrow('SELECT id,request_hash,state FROM sovereign_tasks WHERE tenant_id=$1 AND owner_id=$2 AND idempotency_key=$3',p.tenant,p.user,key)
        if old:
            if old['request_hash']!=fingerprint: raise ValueError('Idempotency key already used for another payload')
            return {'task_id':str(old['id']),'state':old['state'],'replayed':True}
        count=await db.fetchval("SELECT count(*) FROM sovereign_tasks WHERE tenant_id=$1 AND owner_id=$2 AND state IN ('queued','running')",p.tenant,p.user)
        if count>=16: raise ValueError('Owner workflow queue is full')
        await ctx.fence(db)
        await db.execute('''INSERT INTO sovereign_tasks(tenant_id,id,owner_id,operation,payload_cipher,request_hash,idempotency_key,consent_snapshot)
          VALUES($1,$2,$3,$4,$5,$6,$7,$8)''',p.tenant,rid,p.user,operation,encrypted,fingerprint,key,ctx.consent_snapshot)
        await db.execute("INSERT INTO jobs(tenant_id,owner_id,kind,resource_id) VALUES($1,$2,'sovereign',$3)",p.tenant,p.user,rid)
        await audit(db,p.tenant,p.user,'sovereign.task.queued',rid,{'operation':operation})
    return {'task_id':str(rid),'state':'queued','replayed':False}

async def execute(worker,job):
    p=SimpleNamespace(tenant=job['tenant_id'],user=job['owner_id'])
    s=SimpleNamespace(settings=worker.s,pool=worker.pool,models=worker.models,router=worker.router,vault=worker.vault,storage=worker.storage)
    rid=job['resource_id']
    async with scoped(s.pool,p.tenant) as db:
        await worker.assert_lease(db,job)
        row=await db.fetchrow('SELECT * FROM sovereign_tasks WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 FOR UPDATE',p.tenant,p.user,rid)
        if not row or row['state'] in ('complete','cancelled','failed'): return
        await db.execute("UPDATE sovereign_records SET state='revoked',envelope=NULL,revoked_at=now() WHERE tenant_id=$1 AND task_id=$2 AND state='staged'",p.tenant,rid)
        await db.execute("UPDATE sovereign_tasks SET state='running',generation=$3,error_code=NULL WHERE tenant_id=$1 AND id=$2",p.tenant,rid,job['lease_token'])
        await db.execute("UPDATE jobs SET diagnostic=diagnostic - 'analysis' WHERE id=$1 AND lease_token=$2 AND status='running'",job['id'],job['lease_token'])
    ctx=from_state(s,p,task_id=rid,generation=job['lease_token'],job_id=job['id'],consent_snapshot=dict(row['consent_snapshot']))
    try:
        async with scoped(s.pool,p.tenant) as db: await ctx.fence(db)
        spec=registry().get(row['operation'])
        if not spec: raise ValueError('Operation retired')
        payload=await asyncio.to_thread(s.vault.open,row['payload_cipher'],context(p.tenant,p.user,rid,'task-input'))
        if spec[2]: await ctx.require_consent(spec[2])
        async with asyncio.timeout(240):
            result=await spec[0].perform(ctx,row['operation'],payload)
        # The result includes only task output; private agent scratch reasoning is not requested.
        if len(canonical(result))>8*1024*1024: raise ValueError('Workflow result exceeds 8 MiB')
        result={**result,'execution':{'reserved_llm_calls':ctx.router.calls,'reserved_output_tokens':ctx.router.tokens,'external_inference':False}}
        async with scoped(s.pool,p.tenant) as db:
            await ctx.fence(db)
            result=await ctx.commit_effects(db,result)
            cipher=await asyncio.to_thread(s.vault.seal,result,context(p.tenant,p.user,rid,'task-result'))
            await ctx.fence(db)
            # Recheck every input at the publication barrier, including sources deleted mid-run.
            await db.execute("UPDATE sovereign_records SET state='active' WHERE tenant_id=$1 AND owner_id=$2 AND task_id=$3 AND generation=$4 AND state='staged'",p.tenant,p.user,rid,job['lease_token'])
            published=await db.fetchval("UPDATE sovereign_tasks SET state='complete',result_cipher=$4,finished_at=now(),consent_snapshot=$5,shared_sources=$6,source_ids=$7 WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND generation=$8 AND state='running' AND ($9::timestamptz IS NULL OR clock_timestamp()<$9) RETURNING id",p.tenant,p.user,rid,cipher,ctx.consent_snapshot,list(ctx.shared_sources),list(ctx.read_sources),job['lease_token'],min(ctx.publication_deadlines) if ctx.publication_deadlines else None)
            if published!=rid:raise LeaseLost('Workflow deadline, generation or state changed before publication')
            if row['operation']=='research.schedule':
                # Durable delayed outbox, atomically committed with the approved plan.
                next_id=uuid4(); next_payload={'schedule_id':result['record_id']}
                next_cipher=await asyncio.to_thread(s.vault.seal,next_payload,context(p.tenant,p.user,next_id,'task-input'))
                await db.execute('''INSERT INTO sovereign_tasks(tenant_id,id,owner_id,operation,payload_cipher,request_hash,idempotency_key,consent_snapshot,source_ids)
                  VALUES($1,$2,$3,'research.run_schedule',$4,$5,$6,$7,$8)''',p.tenant,next_id,p.user,next_cipher,digest(canonical(['research.run_schedule',next_payload])),UUID(result['record_id']),ctx.consent_snapshot,[UUID(result['record_id'])])
                await db.execute("INSERT INTO jobs(tenant_id,owner_id,kind,resource_id,available_at) VALUES($1,$2,'sovereign',$3,$4)",p.tenant,p.user,next_id,datetime.fromisoformat(result['due_at']))
            await audit(db,p.tenant,p.user,'sovereign.task.completed',rid,{'operation':row['operation'],'llm_calls_reserved':ctx.router.calls})
    except asyncio.CancelledError:
        raise
    except Exception as error:
        from .controller import AnalysisFailure
        permanent=isinstance(error,(ValueError,PermissionError,LeaseLost,ValidationError)) or (isinstance(error,AnalysisFailure) and error.permanent)
        async with scoped(s.pool,p.tenant) as db:
            await db.execute("UPDATE sovereign_records SET state='revoked',envelope=NULL,revoked_at=now() WHERE tenant_id=$1 AND task_id=$2 AND generation=$3 AND state='staged'",p.tenant,rid,job['lease_token'])
            await db.execute("UPDATE sovereign_tasks SET state=$4,error_code=$5 WHERE tenant_id=$1 AND id=$2 AND generation=$3 AND state='running'",p.tenant,rid,job['lease_token'],'failed' if permanent or job['attempts']>=job['max_attempts'] else 'queued',type(error).__name__)
            if isinstance(error,AnalysisFailure):
                await db.execute("UPDATE jobs SET diagnostic=diagnostic || $4::jsonb WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND status='running'",p.tenant,job['id'],job['lease_token'],{'analysis':error.diagnostics})
            await audit(db,p.tenant,p.user,'sovereign.task.failed',rid,{'operation':row['operation'],'code':type(error).__name__,'retryable':not permanent})
        if not permanent: raise

async def task_result(s,p,rid):
    async with scoped(s.pool,p.tenant) as db:
        row=await db.fetchrow('SELECT * FROM sovereign_tasks WHERE tenant_id=$1 AND owner_id=$2 AND id=$3',p.tenant,p.user,rid)
        if not row: return None
        diagnostics=await db.fetchval("SELECT diagnostic FROM jobs WHERE tenant_id=$1 AND owner_id=$2 AND kind='sovereign' AND resource_id=$3",p.tenant,p.user,rid)
    result={k:row[k] for k in ('id','operation','state','error_code','created_at','finished_at')}
    if diagnostics and diagnostics.get('analysis'):result['diagnostics']=diagnostics['analysis']
    if row['state']=='complete' and row['result_cipher']:
        ctx=from_state(s,p,consent_snapshot=dict(row['consent_snapshot']),shared_sources=set(row['shared_sources']),read_sources=set(row['source_ids']))
        async with scoped(s.pool,p.tenant) as db: await ctx.fence(db)
        result['result']=await asyncio.to_thread(s.vault.open,row['result_cipher'],context(p.tenant,p.user,rid,'task-result'))
    return result
