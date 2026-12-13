from __future__ import annotations
import asyncio,json
from uuid import UUID
from fastapi import Request,HTTPException,Depends,Query
from pydantic import BaseModel,ConfigDict,ValidationError,model_validator
from ..db import scoped,audit,enroll
from ..crypto import context
from .common import from_state,SCOPES
from .store import RecordUnavailable
from .service import catalog,submit,task_result

class Consent(BaseModel):
    model_config=ConfigDict(extra='forbid')
    enabled:bool
    acknowledged:bool=False
    @model_validator(mode='after')
    def acknowledgment(self):
        if self.enabled and not self.acknowledged: raise ValueError('Enabling a use requires explicit acknowledgment')
        return self

async def identity(req:Request):
    p=await req.app.state.auth.request(req)
    await enroll(req.app.state.pool,p)
    return p

def translate(error):
    if isinstance(error,RecordUnavailable):return HTTPException(404,'Record unavailable')
    if isinstance(error,PermissionError):return HTTPException(403,'Required consent or authorization unavailable')
    if isinstance(error,ValidationError):
        return HTTPException(422,[{'path':list(x['loc']),'type':x['type']} for x in error.errors(include_input=False,include_url=False,include_context=False)])
    return HTTPException(400,str(error)[:300])

def mount_sovereign(app):
    @app.get('/v1/sovereign/capabilities')
    async def capabilities(req:Request,p=Depends(identity)):
        return {'version':'7.0','operations':catalog(),'defaults':{'external_inference':False,'cross_tenant_sharing':False,
            'automatic_production_promotion':False,'implicit_clipboard_capture':False},
            'assurance':{'receipt':'software_signed','upstream_deletion_proof':False,'hardware_enclave_runtime':'requires_separate_attested_deployment'},
            'receipt_public_key':req.app.state.receipt_signer.public}

    @app.get('/v1/sovereign/consents')
    async def consents(req:Request,p=Depends(identity)):
        async with scoped(req.app.state.pool,p.tenant) as db:
            rows=await db.fetch('SELECT scope,enabled,revision,changed_at FROM sovereign_consents WHERE tenant_id=$1 AND owner_id=$2',p.tenant,p.user)
        by_scope={r['scope']:dict(r) for r in rows}
        return {'consents':[by_scope.get(k,{'scope':k,'enabled':False,'revision':0}) for k in sorted(SCOPES)],
                'notice':'Optional processing is off until enabled. Revocation prevents future use and invalidates linked artifacts. Existing exported copies and trained weights require separate retirement; revocation is not machine unlearning.'}

    @app.get('/v1/sovereign/threshold/{rid}')
    async def threshold_status(rid:UUID,req:Request,p=Depends(identity)):
        from .frontier_state import inspect
        try:return await inspect(from_state(req.app.state,p),rid)
        except (ValueError,PermissionError) as error:raise translate(error) from None

    @app.put('/v1/sovereign/consents/{scope}')
    async def consent(scope:str,body:Consent,req:Request,p=Depends(identity)):
        if scope not in SCOPES:raise HTTPException(404,'Unknown consent scope')
        async with scoped(req.app.state.pool,p.tenant) as db:
            await db.execute('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',str(p.tenant)+str(p.user))
            current=await db.fetchrow('SELECT scope,enabled,revision FROM sovereign_consents WHERE tenant_id=$1 AND owner_id=$2 AND scope=$3 FOR UPDATE',p.tenant,p.user,scope)
            if current and current['enabled']==body.enabled:return dict(current)
            r=await db.fetchrow('''INSERT INTO sovereign_consents(tenant_id,owner_id,scope,enabled) VALUES($1,$2,$3,$4)
              ON CONFLICT(tenant_id,owner_id,scope) DO UPDATE SET enabled=excluded.enabled,
              revision=sovereign_consents.revision+1,changed_at=now() RETURNING scope,enabled,revision''',p.tenant,p.user,scope,body.enabled)
            # Any revision change closes active workflows and old publication grants.
            await db.execute("UPDATE sovereign_tasks SET state='cancelled',result_cipher=NULL,error_code='consent_changed' WHERE tenant_id=$1 AND owner_id=$2 AND consent_snapshot ? $3 AND state IN ('queued','running','complete')",p.tenant,p.user,scope)
            await db.execute('UPDATE sovereign_contributions SET withdrawn_at=now() WHERE tenant_id=$1 AND owner_id=$2 AND scope=$3 AND withdrawn_at IS NULL',p.tenant,p.user,scope)
            if not body.enabled:
                ids=await db.fetch("SELECT id FROM sovereign_records WHERE tenant_id=$1 AND owner_id=$2 AND $3=ANY(consent_scopes) AND state<>'revoked'",p.tenant,p.user,scope)
                for row in ids:await db.fetchval('SELECT revoke_sovereign_lineage($1,$2,$3)',p.tenant,p.user,row['id'])
            await audit(db,p.tenant,p.user,'sovereign.consent.changed',metadata={'scope':scope,'enabled':body.enabled,'revision':r['revision']})
        return dict(r)

    @app.post('/v1/sovereign/tasks',status_code=202)
    async def queue(req:Request,p=Depends(identity)):
        raw=bytearray()
        async for part in req.stream():
            raw.extend(part)
            if len(raw)>8*1024*1024:raise HTTPException(413,'Workflow request exceeds 8 MiB')
        try:
            body=json.loads(raw)
            if not isinstance(body,dict) or set(body)!={'operation','payload','idempotency_key'}:raise ValueError('Supply operation, payload and idempotency_key')
            return await submit(req.app.state,p,body['operation'],body['payload'],body['idempotency_key'])
        except (ValueError,PermissionError) as error:raise translate(error) from None

    @app.get('/v1/sovereign/runtime/assurance')
    async def runtime_assurance(req:Request,p=Depends(identity)):
        from .runtime_assurance import snapshot
        async with scoped(req.app.state.pool,p.tenant) as db:
            return await snapshot(db,p)

    from .intelligence_dossier import mount_dossier
    mount_dossier(app, identity, translate)

    @app.get('/v1/sovereign/tasks')
    async def tasks(req:Request,p=Depends(identity)):
        async with scoped(req.app.state.pool,p.tenant) as db:
            rows=await db.fetch('SELECT id,operation,state,error_code,created_at,finished_at FROM sovereign_tasks WHERE tenant_id=$1 AND owner_id=$2 ORDER BY created_at DESC LIMIT 100',p.tenant,p.user)
        return {'tasks':[dict(x) for x in rows]}

    @app.get('/v1/sovereign/tasks/{rid}')
    async def task(rid:UUID,req:Request,p=Depends(identity)):
        try: result=await task_result(req.app.state,p,rid)
        except (ValueError,PermissionError) as error:raise translate(error) from None
        if result is None:raise HTTPException(404,'Task unavailable')
        return result

    @app.delete('/v1/sovereign/tasks/{rid}')
    async def cancel(rid:UUID,req:Request,p=Depends(identity)):
        async with scoped(req.app.state.pool,p.tenant) as db:
            updated=await db.fetchval("UPDATE sovereign_tasks SET state='cancelled',result_cipher=NULL,error_code='owner_cancelled' WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 RETURNING id",p.tenant,p.user,rid)
            if not updated:raise HTTPException(404,'Task unavailable')
            ids=await db.fetch("SELECT id FROM sovereign_records WHERE tenant_id=$1 AND owner_id=$2 AND task_id=$3 AND state<>'revoked'",p.tenant,p.user,rid)
            for row in ids:await db.fetchval('SELECT revoke_sovereign_lineage($1,$2,$3)',p.tenant,p.user,row['id'])
            await audit(db,p.tenant,p.user,'sovereign.task.cancelled',rid)
        return {'cancelled':True,'execution':'Running isolated work may continue until its deadline, but its results cannot publish.'}

    @app.get('/v1/sovereign/records')
    async def records(req:Request,kind:str=Query(pattern=r'^[a-z][a-z0-9_.-]{0,79}$'),p=Depends(identity)):
        return {'records':await from_state(req.app.state,p).store.list(kind)}

    @app.get('/v1/sovereign/records/{rid}')
    async def record(rid:UUID,req:Request,p=Depends(identity)):
        try:
            value=await from_state(req.app.state,p).store.get(rid)
            from .frontier_common import sha
            # Hash the exact server-side JSON representation, avoiding float
            # serialization differences when clients bind source quotations.
            return {**value,'payload_sha256':sha(value['payload'])}
        except (ValueError,PermissionError) as error:raise translate(error) from None

    @app.delete('/v1/sovereign/records/{rid}')
    async def erase(rid:UUID,req:Request,p=Depends(identity)):
        try:n=await from_state(req.app.state,p).store.erase(rid)
        except (ValueError,PermissionError) as error:raise translate(error) from None
        return {'revoked_records':n}

    @app.get('/v1/sovereign/contributions')
    async def contributions(req:Request,p=Depends(identity)):
        async with scoped(req.app.state.pool,p.tenant) as db:
            rows=await db.fetch('SELECT id,scope,record_id,created_at,withdrawn_at FROM sovereign_contributions WHERE tenant_id=$1 AND owner_id=$2 ORDER BY created_at DESC LIMIT 100',p.tenant,p.user)
        return {'contributions':[dict(r) for r in rows]}

    @app.delete('/v1/sovereign/contributions/{rid}')
    async def withdraw(rid:UUID,req:Request,p=Depends(identity)):
        async with scoped(req.app.state.pool,p.tenant) as db:
            n=await db.fetchval('UPDATE sovereign_contributions SET withdrawn_at=now() WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 RETURNING id',p.tenant,p.user,rid)
            if not n:raise HTTPException(404,'Contribution unavailable')
            await audit(db,p.tenant,p.user,'sovereign.contribution.withdrawn',rid)
        return {'withdrawn':True}

    @app.get('/v1/sovereign/matches')
    async def matches(req:Request,p=Depends(identity)):
        async with scoped(req.app.state.pool,p.tenant) as db:
            rows=await db.fetch('''SELECT m.id,m.offer_a,m.offer_b,m.accepted_a,m.accepted_b,m.created_at,a.owner_id AS owner_a,b.owner_id AS owner_b,a.record_id AS record_a,b.record_id AS record_b
             FROM sovereign_matches m JOIN sovereign_contributions a ON (a.tenant_id,a.id)=(m.tenant_id,m.offer_a)
             JOIN sovereign_contributions b ON (b.tenant_id,b.id)=(m.tenant_id,m.offer_b)
             JOIN sovereign_consents ca ON (ca.tenant_id,ca.owner_id,ca.scope)=(a.tenant_id,a.owner_id,a.scope)
             JOIN sovereign_consents cb ON (cb.tenant_id,cb.owner_id,cb.scope)=(b.tenant_id,b.owner_id,b.scope)
             WHERE m.tenant_id=$1 AND (a.owner_id=$2 OR b.owner_id=$2) AND a.withdrawn_at IS NULL AND b.withdrawn_at IS NULL
             AND a.expires_at>now() AND b.expires_at>now() AND ca.enabled AND cb.enabled AND ca.revision=a.consent_revision AND cb.revision=b.consent_revision
             ORDER BY m.created_at DESC LIMIT 100''',p.tenant,p.user)
            from .lineage import source_live
            ctx=from_state(req.app.state,p);visible=[]
            for row in rows:
                if not await source_live(ctx,db,row['record_a'],owner=row['owner_a'],lock=True) or not await source_live(ctx,db,row['record_b'],owner=row['owner_b'],lock=True):continue
                item={k:row[k] for k in ('id','offer_a','offer_b','accepted_a','accepted_b','created_at')}
                item['participants']=[str(row['owner_a']),str(row['owner_b'])] if row['accepted_a'] and row['accepted_b'] else []
                visible.append(item)
        return {'matches':visible}

    @app.get('/v1/interactions/{iid}/receipt')
    async def receipt(iid:UUID,req:Request,p=Depends(identity)):
        s=req.app.state
        async with scoped(s.pool,p.tenant) as db:
            row=await db.fetchrow('''SELECT r.id,r.receipt_cipher FROM sovereign_receipts r
              JOIN interaction_logs i ON (i.tenant_id,i.id)=(r.tenant_id,r.interaction_id)
              WHERE r.tenant_id=$1 AND r.owner_id=$2 AND r.interaction_id=$3 AND i.deleted_at IS NULL''',p.tenant,p.user,iid)
        if not row:raise HTTPException(404,'Receipt unavailable')
        return await asyncio.to_thread(s.vault.open,row['receipt_cipher'],context(p.tenant,p.user,row['id'],'receipt'))
