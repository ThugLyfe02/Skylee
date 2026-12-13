"""Tenant-scoped investigation, explicit per-resource grants, and immutable access records."""
import asyncio
from datetime import datetime
from types import SimpleNamespace
from uuid import UUID
from urllib.parse import quote
from fastapi import APIRouter,Request,Depends,HTTPException,Query
from fastapi.responses import Response
from pydantic import BaseModel,Field
from .auth import require_admin
from .db import scoped,audit,vector,enroll
from .crypto import context
from .sovereign.lineage import source_live

class ReviewBody(BaseModel):
    approve:bool
    purpose:str=Field(min_length=8,max_length=250)

async def log_access(c,p,owner,resource,action,purpose):
    await c.execute('INSERT INTO admin_access_logs(tenant_id,admin_id,target_user_id,resource_id,action,purpose) VALUES($1,$2,$3,$4,$5,$6)',p.tenant,p.user,owner,resource,action,purpose)
    await audit(c,p.tenant,p.user,'admin.'+action,resource,{'target_user':str(owner)})

async def grant(c,p,gid,kind,rid):
    row=await c.fetchrow('SELECT * FROM inspection_grants WHERE tenant_id=$1 AND id=$2 AND admin_id=$3 AND kind=$4 AND resource_id=$5 AND revoked_at IS NULL AND expires_at>now()',p.tenant,gid,p.user,kind,rid)
    if not row: raise HTTPException(403,'Active resource-specific inspection grant required')
    return row

def mount_admin(app):
    r=APIRouter()
    async def auth(req:Request):
        p=await req.app.state.auth.request(req);require_admin(p);await enroll(req.app.state.pool,p);return p
    @r.get('/v1/admin/users')
    async def users(req:Request,p=Depends(auth)):
        async with scoped(req.app.state.pool,p.tenant) as c:
            rows=await c.fetch('''SELECT u.id,u.created_at,coalesce(i.prompts,0) prompts,coalesce(i.tokens,0) tokens,coalesce(f.files,0) files,coalesce(f.bytes,0) bytes,s.last_seen FROM users u LEFT JOIN LATERAL (SELECT count(*) prompts,sum(prompt_tokens+completion_tokens) tokens FROM interaction_logs WHERE tenant_id=u.tenant_id AND owner_id=u.id) i ON true LEFT JOIN LATERAL (SELECT count(*) files,sum(size_bytes) bytes FROM user_files WHERE tenant_id=u.tenant_id AND owner_id=u.id AND state<>'deleted') f ON true LEFT JOIN LATERAL (SELECT max(last_seen_at) last_seen FROM user_sessions WHERE tenant_id=u.tenant_id AND owner_id=u.id) s ON true WHERE u.tenant_id=$1 ORDER BY s.last_seen DESC NULLS LAST LIMIT 200''',p.tenant)
            await audit(c,p.tenant,p.user,'admin.user_directory')
        return {'users':[dict(x) for x in rows]}
    @r.get('/v1/admin/search')
    async def search(req:Request,purpose:str=Query(min_length=8,max_length=250),q:str=Query(default='',max_length=500),user_id:UUID|None=None,start:datetime|None=None,end:datetime|None=None,file_type:str|None=None,model_used:str|None=None,negative_feedback_only:bool=False,p=Depends(auth)):
        s=req.app.state;safe=await s.models.project(q) if q else '';v=vector((await s.models.vectors([safe],True))[0]) if safe else None
        async with scoped(s.pool,p.tenant) as c:
            # Redacted index only; results expose identifiers and operational metadata, not snippets.
            chats=[] if file_type else await c.fetch('''SELECT id,owner_id,conversation_id,created_at,model,state,feedback,ts_rank_cd(fts,plainto_tsquery('simple',$3)) lexical_rank,CASE WHEN search_embedding IS NOT NULL AND $8::vector IS NOT NULL THEN 1-(search_embedding <=> $8::vector) END semantic_rank FROM interaction_logs WHERE tenant_id=$1 AND ($2::uuid IS NULL OR owner_id=$2) AND ($3='' OR fts@@plainto_tsquery('simple',$3) OR (search_embedding IS NOT NULL AND $8::vector IS NOT NULL AND 1-(search_embedding <=> $8::vector)>0.75)) AND ($4::timestamptz IS NULL OR created_at>=$4) AND ($5::timestamptz IS NULL OR created_at<=$5) AND ($6::text IS NULL OR model=$6) AND (NOT $7 OR feedback=-1) AND length(raw_cipher)>0 ORDER BY lexical_rank DESC,semantic_rank DESC NULLS LAST,created_at DESC LIMIT 100''',p.tenant,user_id,safe,start,end,model_used,negative_feedback_only,v)
            files=[] if model_used or negative_feedback_only else await c.fetch('''SELECT f.id,f.owner_id,f.created_at,f.mime_type,f.state,f.size_bytes,max(CASE WHEN ch.fts@@plainto_tsquery('simple',$3) THEN ts_rank_cd(ch.fts,plainto_tsquery('simple',$3)) ELSE 0 END) lexical_rank,max(CASE WHEN $7::vector IS NOT NULL THEN 1-(ch.embedding <=> $7::vector) END) semantic_rank FROM user_files f LEFT JOIN child_chunks ch ON ch.tenant_id=f.tenant_id AND ch.file_id=f.id WHERE f.tenant_id=$1 AND ($2::uuid IS NULL OR f.owner_id=$2) AND ($4::timestamptz IS NULL OR f.created_at>=$4) AND ($5::timestamptz IS NULL OR f.created_at<=$5) AND ($6::text IS NULL OR f.mime_type=$6) GROUP BY f.tenant_id,f.id HAVING $3='' OR bool_or(ch.fts@@plainto_tsquery('simple',$3)) OR max(CASE WHEN $7::vector IS NOT NULL THEN 1-(ch.embedding <=> $7::vector) END)>0.75 ORDER BY lexical_rank DESC NULLS LAST,semantic_rank DESC NULLS LAST,f.created_at DESC LIMIT 100''',p.tenant,user_id,safe,start,end,file_type,v)
            events=await c.fetch('''SELECT seq,actor_id,event_type,resource_id,created_at FROM platform_audit_events WHERE tenant_id=$1 AND ($2::uuid IS NULL OR actor_id=$2) AND ($3='' OR to_tsvector('simple',event_type||' '||metadata::text)@@plainto_tsquery('simple',$3)) AND ($4::timestamptz IS NULL OR created_at>=$4) AND ($5::timestamptz IS NULL OR created_at<=$5) ORDER BY created_at DESC LIMIT 100''',p.tenant,user_id,safe,start,end)
            # Search access is audited even though no raw values are returned; purpose is retained separately.
            await log_access(c,p,user_id or p.user,p.tenant,'search',purpose)
        return {'interactions':[dict(x) for x in chats],'files':[dict(x) for x in files],'events':[dict(x) for x in events]}
    @r.get('/v1/admin/interactions/{iid}')
    async def inspect(iid:UUID,grant_id:UUID,req:Request,purpose:str=Query(min_length=8,max_length=250),p=Depends(auth)):
        s=req.app.state;t=p.tenant
        async with scoped(s.pool,t) as c:
            g=await grant(c,p,grant_id,'interaction',iid);u=g['owner_id']
            row=await c.fetchrow('SELECT * FROM interaction_logs WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND length(raw_cipher)>0 AND deleted_at IS NULL',t,u,iid)
            if not row: raise HTTPException(404,'Resource unavailable')
            frames=await c.fetch('SELECT seq,cipher FROM output_frames WHERE tenant_id=$1 AND interaction_id=$2 ORDER BY seq',t,iid)
            traces=await c.fetch('SELECT rank,score,citation,context_cipher FROM retrieval_traces WHERE tenant_id=$1 AND interaction_id=$2 ORDER BY rank',t,iid)
            attempts=await c.fetch('SELECT provider,model,stage,outcome,ttft_ms,created_at FROM inference_attempts WHERE tenant_id=$1 AND interaction_id=$2 ORDER BY created_at',t,iid)
            files=await c.fetch('SELECT file_id FROM interaction_files WHERE tenant_id=$1 AND interaction_id=$2',t,iid)
            await log_access(c,p,u,iid,'interaction.read',purpose)
        async def open_field(col,label):return await asyncio.to_thread(s.vault.open,row[col],context(t,u,iid,label)) if row[col] else None
        response=await open_field('response_cipher','response')
        if response is None: response={'delivered':''.join([await asyncio.to_thread(s.vault.open,x['cipher'],context(t,u,iid,f"frame:{x['seq']}")) for x in frames]),'provider_output':None}
        return {'interaction_id':iid,'owner_id':u,'conversation_id':row['conversation_id'],'parent_id':row['parent_id'],'state':row['state'],'raw_request':await open_field('raw_cipher','raw'),'compiled_request':await open_field('compiled_cipher','compiled'),'pii_mapping':await open_field('pii_cipher','pii'),'response':response,'retrieval':[dict(rank=x['rank'],score=x['score'],citation=x['citation'],context=await asyncio.to_thread(s.vault.open,x['context_cipher'],context(t,u,iid,f"retrieval:{x['rank']}"))) for x in traces],'attempts':[dict(x) for x in attempts],'file_ids':[x['file_id'] for x in files],'usage':{k:row[k] for k in ('prompt_tokens','completion_tokens','cost_usd','latency_ms','ttft_ms','model','provider','prompt_version')}}
    @r.get('/v1/admin/files/{fid}/parsed')
    async def parsed(fid:UUID,grant_id:UUID,req:Request,purpose:str=Query(min_length=8,max_length=250),p=Depends(auth)):
        s=req.app.state;t=p.tenant
        async with scoped(s.pool,t) as c:
            g=await grant(c,p,grant_id,'file',fid);u=g['owner_id']
            if not await c.fetchval('SELECT 1 FROM user_files WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND deleted_at IS NULL',t,u,fid):raise HTTPException(404,'File not available')
            rows=await c.fetch('SELECT page,parsed_cipher,parser FROM document_pages WHERE tenant_id=$1 AND owner_id=$2 AND file_id=$3 ORDER BY page',t,u,fid);await log_access(c,p,u,fid,'file.parsed.read',purpose)
        return {'pages':[{'page':x['page'],'parser':x['parser'],'text':await asyncio.to_thread(s.vault.open,x['parsed_cipher'],context(t,u,fid,f"page:{x['page']}"))} for x in rows]}
    @r.get('/v1/admin/files/{fid}/download')
    async def download(fid:UUID,grant_id:UUID,req:Request,purpose:str=Query(min_length=8,max_length=250),p=Depends(auth)):
        s=req.app.state;t=p.tenant
        async with scoped(s.pool,t) as c:
            g=await grant(c,p,grant_id,'file',fid);u=g['owner_id'];row=await c.fetchrow('SELECT * FROM user_files WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND deleted_at IS NULL',t,u,fid)
            if not row:raise HTTPException(404,'File not available')
            await log_access(c,p,u,fid,'file.download',purpose)
        data=await asyncio.to_thread(s.storage.download,row);name=await asyncio.to_thread(s.vault.open,row['filename_cipher'],context(t,u,fid,'filename'))
        return Response(data,media_type='application/octet-stream',headers={'Content-Disposition':"attachment; filename*=UTF-8''"+quote(name,safe=''),'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})
    @r.get('/v1/admin/grants')
    async def grants(req:Request,p=Depends(auth)):
        async with scoped(req.app.state.pool,p.tenant) as c:
            rows=await c.fetch('SELECT id,owner_id,session_id,resource_id,kind,expires_at FROM inspection_grants WHERE tenant_id=$1 AND admin_id=$2 AND revoked_at IS NULL AND expires_at>now() ORDER BY expires_at',p.tenant,p.user)
        return {'grants':[dict(x) for x in rows]}
    @r.get('/v1/admin/examples')
    async def candidate_examples(req:Request,p=Depends(auth)):
        # Metadata only. Raw example inspection requires an interaction grant.
        async with scoped(req.app.state.pool,p.tenant) as c:
            rows=await c.fetch("SELECT id,owner_id,interaction_id,score,status FROM few_shot_examples WHERE tenant_id=$1 AND status='candidate' ORDER BY score DESC LIMIT 100",p.tenant)
        return {'examples':[dict(x) for x in rows]}
    @r.post('/v1/admin/examples/{eid}/review')
    async def review(eid:UUID,body:ReviewBody,req:Request,grant_id:UUID,p=Depends(auth)):
        async with scoped(req.app.state.pool,p.tenant) as c:
            row=await c.fetchrow("SELECT owner_id,interaction_id FROM few_shot_examples WHERE tenant_id=$1 AND id=$2 AND status='candidate'",p.tenant,eid)
            if not row:raise HTTPException(404,'Candidate unavailable')
            g=await grant(c,p,grant_id,'interaction',row['interaction_id'])
            if g['owner_id']!=row['owner_id']: raise HTTPException(403,'Grant mismatch')
            if p.user==row['owner_id']:raise HTTPException(403,'Independent reviewer required')
            if body.approve and not await source_live(SimpleNamespace(tenant=p.tenant,owner=row['owner_id']),c,row['interaction_id'],lock=True):
                raise HTTPException(409,'Candidate source dependencies were withdrawn')
            result=await c.execute("UPDATE few_shot_examples SET status=$3,reviewed_by=$4,reviewed_at=now() WHERE tenant_id=$1 AND id=$2 AND status='candidate'",p.tenant,eid,'approved' if body.approve else 'rejected',p.user)
            if result!='UPDATE 1':raise HTTPException(409,'Candidate changed')
            await log_access(c,p,row['owner_id'],eid,'example.review',body.purpose)
        return {'ok':True}
    app.include_router(r)
