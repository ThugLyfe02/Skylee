"""Tenant-scoped intelligence metrics and independent model qualification controls."""
from uuid import UUID
from datetime import datetime,timezone,timedelta
from fastapi import Depends,Request,HTTPException,Query
from pydantic import BaseModel,Field,ConfigDict
from ..auth import require_admin
from ..db import scoped,audit,enroll
from ..crypto import canonical,digest
from .scheduler import fingerprint
from .firewall import gate
from .context import VERSION as PACK_VERSION
from .retrieval import VERSION as RETRIEVAL_VERSION
from .epistemic import VERSION as EVIDENCE_VERSION

class Approval(BaseModel):
    model_config=ConfigDict(extra='forbid')
    run_id:UUID
    suite_sha256:str=Field(pattern=r'^[a-f0-9]{64}$')
    purpose:str=Field(min_length=12,max_length=250)
    expires_hours:int=Field(default=168,ge=1,le=720)
    revision_verified:bool


def mount_intelligence(app):
    async def identity(req:Request):return await req.app.state.auth.request(req)
    @app.get('/v1/intelligence/interactions/{iid}')
    async def interaction_intelligence(iid:UUID,req:Request,p=Depends(identity)):
        async with scoped(req.app.state.pool,p.tenant) as c:
            row=await c.fetchrow('''SELECT x.retrieval,x.packing,x.evidence,x.diagnosis,x.claim_audit,x.created_at FROM intelligence_runs x JOIN interaction_logs i ON i.tenant_id=x.tenant_id AND i.id=x.interaction_id AND i.owner_id=x.owner_id WHERE x.tenant_id=$1 AND x.owner_id=$2 AND x.interaction_id=$3 AND i.deleted_at IS NULL''',p.tenant,p.user,iid)
        if not row:raise HTTPException(404,'Intelligence record unavailable')
        return dict(row)

    @app.get('/v1/admin/intelligence/overview')
    async def overview(req:Request,purpose:str=Query(min_length=8,max_length=250),days:int=Query(default=7,ge=1,le=30),p=Depends(identity)):
        require_admin(p);await enroll(req.app.state.pool,p)
        async with scoped(req.app.state.pool,p.tenant) as c:
            window=''' FROM intelligence_runs x JOIN interaction_logs i ON i.tenant_id=x.tenant_id AND i.id=x.interaction_id AND i.deleted_at IS NULL WHERE x.tenant_id=$1 AND x.created_at>=now()-make_interval(days=>$2)'''
            evidence=await c.fetch("SELECT x.evidence->>'status' status,count(*) count"+window+" GROUP BY 1 ORDER BY 2 DESC",p.tenant,days)
            failures=await c.fetch("SELECT x.diagnosis->>'label' label,count(*) count"+window+" GROUP BY 1 ORDER BY 2 DESC",p.tenant,days)
            modes=await c.fetch("SELECT x.retrieval->'plan'->>'mode' mode,count(*) count"+window+" GROUP BY 1 ORDER BY 2 DESC",p.tenant,days)
            stages=await c.fetch('''WITH samples AS (SELECT jsonb_array_elements(x.diagnosis->'stages') stage'''+window+''') SELECT stage->>'stage' stage,count(*) samples,percentile_cont(.95) WITHIN GROUP(ORDER BY (stage->>'ms')::float8) p95_ms FROM samples GROUP BY 1 ORDER BY 1''',p.tenant,days)
            experiments=await c.fetch('SELECT id,qualified,created_at,suite_digest,report->>\'treatment\' treatment,report->\'delta\' delta,report->\'reasons\' reasons FROM counterfactual_runs WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 50',p.tenant)
            qualifications=await c.fetch('SELECT provider,model,tier,quality,expires_at,run_id FROM model_qualifications WHERE tenant_id=$1 AND expires_at>now() ORDER BY provider',p.tenant)
            ingest=await c.fetch("SELECT coalesce(j.diagnostic->>'label','not_observed') label,count(*) count FROM jobs j JOIN user_files f ON f.tenant_id=j.tenant_id AND f.id=j.resource_id AND f.owner_id=j.owner_id AND f.state<>'deleted' WHERE j.tenant_id=$1 AND j.kind='ingest' AND j.created_at>=now()-make_interval(days=>$2) GROUP BY 1 ORDER BY 2 DESC",p.tenant,days)
            assertions=await c.fetchval("SELECT count(*) FROM temporal_assertions a JOIN user_files f ON f.tenant_id=a.tenant_id AND f.id=a.file_id AND f.state='ready' WHERE a.tenant_id=$1",p.tenant)
            await audit(c,p.tenant,p.user,'admin.intelligence_overview',metadata={'days':days,'purpose':purpose})
        return {'window_days':days,'evidence':[dict(x) for x in evidence],'failure_hypotheses':[dict(x) for x in failures],'ingestion_diagnostics':[dict(x) for x in ingest],'retrieval_modes':[dict(x) for x in modes],'stage_latency':[dict(x) for x in stages],'temporal_assertions':assertions,'experiments':[dict(x) for x in experiments],'qualifications':[dict(x) for x in qualifications],'providers':[{'name':x.name,'model':x.model,'tier':x.tier,'kind':x.kind,'authorized':x.authorized(),'revision':x.revision,'context_tokens':x.context_tokens,'max_parallel':x.max_parallel} for x in req.app.state.settings.providers]}

    @app.get('/v1/admin/intelligence/experiments/{rid}')
    async def experiment(rid:UUID,req:Request,purpose:str=Query(min_length=8,max_length=250),p=Depends(identity)):
        require_admin(p);await enroll(req.app.state.pool,p)
        async with scoped(req.app.state.pool,p.tenant) as c:
            row=await c.fetchrow('SELECT * FROM counterfactual_runs WHERE tenant_id=$1 AND id=$2',p.tenant,rid)
            if not row:raise HTTPException(404,'Experiment unavailable')
            await audit(c,p.tenant,p.user,'admin.intelligence_experiment',rid,{'purpose':purpose})
        # No arbitrary instruction text or fixture prompts are returned by this metadata view.
        return {k:row[k] for k in ('id','suite_digest','baseline_digest','candidate_digest','qualified','report','created_at')}

    @app.post('/v1/admin/intelligence/qualifications')
    async def approve(body:Approval,req:Request,p=Depends(identity)):
        from ..main import BASE_PROMPT
        require_admin(p);await enroll(req.app.state.pool,p)
        from .retrieval import freshness_half_life
        if freshness_half_life() is not None:raise HTTPException(409,'Upload freshness policy requires separate live qualification')
        if not body.revision_verified:raise HTTPException(400,'Independent model artifact verification required')
        async with scoped(req.app.state.pool,p.tenant) as c:
            row=await c.fetchrow('SELECT * FROM counterfactual_runs WHERE tenant_id=$1 AND id=$2 AND qualified AND suite_digest=$3',p.tenant,body.run_id,body.suite_sha256)
            if not row:raise HTTPException(409,'No matching qualified evaluation')
            if row['submitted_by']==p.user:raise HTTPException(403,'Experiment submitter cannot approve their own qualification')
            a,b=row['baseline_config'],row['candidate_config']; report=row['report']
            if digest(canonical(a))!=row['baseline_digest'] or digest(canonical(b))!=row['candidate_digest'] or not gate(report['results'])['qualified'] or report.get('treatment')!='provider':raise HTTPException(409,'Evaluation does not meet independent gate')
            if any(a.get(k)!=b.get(k) for k in ('instructions','retrieval','context_limit','base_prompt_digest','retrieval_policy','packing_policy','evidence_policy','tier','max_tokens','context_budget','repetitions')):raise HTTPException(409,'Model-only treatment required')
            if b.get('instructions') or b.get('retrieval')!='adaptive' or b.get('context_limit')!=7 or b.get('base_prompt_digest')!=digest(BASE_PROMPT.encode()) or b.get('retrieval_policy')!=RETRIEVAL_VERSION or b.get('packing_policy')!=PACK_VERSION or b.get('evidence_policy')!=EVIDENCE_VERSION:raise HTTPException(409,'Evaluation policy does not match current live policy')
            provider=next((x for x in req.app.state.settings.providers if x.name==b['provider']),None)
            baseline=next((x for x in req.app.state.settings.providers if x.name==a['provider']),None)
            if not provider or not baseline or not provider.revision or not baseline.revision or not provider.authorized() or not baseline.authorized() or fingerprint(provider)!=b['provider_digest'] or fingerprint(baseline)!=a['provider_digest'] or provider.kind!='local' or baseline.kind!='local' or b['tier']!=provider.tier:raise HTTPException(409,'Provider revision or eligibility mismatch')
            expires=datetime.now(timezone.utc)+timedelta(hours=body.expires_hours)
            score=gate(report['results'])['candidate_score']
            await c.execute('''INSERT INTO model_qualifications(tenant_id,provider,model,provider_digest,tier,run_id,approved_by,quality,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(tenant_id,provider,model,tier) DO UPDATE SET provider_digest=excluded.provider_digest,run_id=excluded.run_id,approved_by=excluded.approved_by,quality=excluded.quality,expires_at=excluded.expires_at''',p.tenant,provider.name,provider.model,fingerprint(provider),provider.tier,body.run_id,p.user,score,expires)
            await audit(c,p.tenant,p.user,'model.qualified',body.run_id,{'provider':provider.name,'suite_digest':body.suite_sha256,'purpose':body.purpose,'expires_at':expires.isoformat()})
        return {'qualified_provider':provider.name,'quality':score,'expires_at':expires,'scope':'tenant synthetic benchmark preference; not universal accuracy guarantee'}

    @app.delete('/v1/admin/intelligence/qualifications/{provider}')
    async def revoke(provider:str,req:Request,purpose:str=Query(min_length=8,max_length=250),p=Depends(identity)):
        require_admin(p);await enroll(req.app.state.pool,p)
        async with scoped(req.app.state.pool,p.tenant) as c:
            result=await c.execute('DELETE FROM model_qualifications WHERE tenant_id=$1 AND provider=$2',p.tenant,provider)
            await audit(c,p.tenant,p.user,'model.qualification_revoked',metadata={'provider':provider,'purpose':purpose})
        return {'result':result}
