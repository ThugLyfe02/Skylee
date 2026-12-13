from __future__ import annotations
import asyncio
from uuid import UUID, uuid4
from ..crypto import canonical, context, digest
from ..db import scoped, audit

class RecordUnavailable(ValueError):
    """Same error for absent, revoked and unauthorized records."""

class Store:
    def __init__(self, ctx):
        self.ctx = ctx

    async def create(self, kind, payload, parents=None, metadata=None):
        c = self.ctx
        parents = list(dict.fromkeys(UUID(str(x)) for x in (parents or [])))
        if len(parents) > 256:
            raise ValueError('Too many provenance parents')
        for parent in parents:
            await self.describe(parent)
        value = {'payload': payload, 'metadata': metadata or {}}
        raw = canonical(value)
        if len(raw) > 12 * 1024 * 1024:
            raise ValueError('Record exceeds 12 MiB')
        rid = uuid4()
        blob = await asyncio.to_thread(c.vault.seal, value, context(c.tenant,c.owner,rid,'sovereign'))
        async with scoped(c.pool,c.tenant) as db:
            await c.fence(db)
            # Lock sources against a concurrent delete/revocation until the child is committed.
            for parent in parents:
                if not await self._source_live(db,parent,lock=True):
                    raise RecordUnavailable('Source unavailable')
            await db.execute('''INSERT INTO sovereign_records
                (tenant_id,id,owner_id,kind,envelope,content_hash,parents,consent_scopes,task_id,generation,state)
                VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)''',
                c.tenant,rid,c.owner,kind,blob,digest(raw),parents,list(c.consent_snapshot),
                c.task_id,c.generation,'staged' if c.task_id else 'active')
            await db.execute('UPDATE sovereign_records SET shared_parents=$4 WHERE tenant_id=$1 AND owner_id=$2 AND id=$3',c.tenant,c.owner,rid,list(c.shared_sources))
            inherited=await db.fetch('SELECT consent_scopes FROM sovereign_records WHERE tenant_id=$1 AND owner_id=$2 AND id=ANY($3::uuid[])',c.tenant,c.owner,parents)
            scopes=sorted(set(c.consent_snapshot).union(*(set(r['consent_scopes']) for r in inherited)))
            await db.execute('UPDATE sovereign_records SET consent_scopes=$4 WHERE tenant_id=$1 AND owner_id=$2 AND id=$3',c.tenant,c.owner,rid,scopes)
            await audit(db,c.tenant,c.owner,'sovereign.record.created',rid,{'kind':kind,'parents':len(parents)})
        c.read_sources.add(rid)
        return rid

    async def _source_live(self, db, rid, lock=False):
        from .lineage import source_live
        return await source_live(self.ctx,db,rid,lock=lock)

    async def describe(self, rid, kind=None):
        """Authorize and size a source before decrypting its potentially large payload.

        Descriptors contain operational metadata only. An encrypted byte count
        bounds payload admission; it is not a claim about tokenizer length.
        The caller's publication fence must still check every recorded source.
        """
        c=self.ctx; rid=UUID(str(rid))
        async with scoped(c.pool,c.tenant) as db:
            if not await self._source_live(db,rid,lock=True):
                raise RecordUnavailable('Source or dependency unavailable')
            row=await db.fetchrow('''SELECT id,kind,parents,created_at,content_hash,
                octet_length(envelope) AS encrypted_bytes FROM sovereign_records
                WHERE tenant_id=$1 AND owner_id=$2 AND id=$3
                AND (state='active' OR (state='staged' AND task_id=$4 AND generation=$5))''',
                c.tenant,c.owner,rid,c.task_id,c.generation)
            if row:
                if kind and row['kind']!=kind:raise RecordUnavailable('Record unavailable')
                c.read_sources.add(rid)
                return {'id':str(rid),'kind':row['kind'],'parents':[str(x) for x in row['parents']],
                    'created_at':row['created_at'].isoformat(),'content_hash':row['content_hash'],
                    'metadata':{'encrypted_bytes':row['encrypted_bytes']}}
            if not kind or kind=='source.file':
                row=await db.fetchrow('''SELECT f.id,f.state,f.mime_type,f.size_bytes,f.sha256,f.created_at,
                    (SELECT coalesce(sum(octet_length(p.parsed_cipher)),0) FROM document_pages p
                     WHERE p.tenant_id=f.tenant_id AND p.owner_id=f.owner_id AND p.file_id=f.id) AS parsed_encrypted_bytes
                    FROM user_files f WHERE f.tenant_id=$1 AND f.owner_id=$2 AND f.id=$3 AND f.deleted_at IS NULL''',
                    c.tenant,c.owner,rid)
                if row:
                    c.read_sources.add(rid)
                    return {'id':str(rid),'kind':'source.file','parents':[],
                        'created_at':row['created_at'].isoformat(),'content_hash':row['sha256'],
                        'metadata':{k:row[k] for k in ('state','mime_type','size_bytes','sha256','parsed_encrypted_bytes')}}
            if not kind or kind=='source.interaction':
                row=await db.fetchrow('''SELECT id,parent_id,conversation_id,sovereign_source_ids,created_at,
                    coalesce(octet_length(raw_cipher),0)+coalesce(octet_length(response_cipher),0)+
                    coalesce(octet_length(compiled_cipher),0)+coalesce(octet_length(pii_cipher),0) AS encrypted_bytes
                    FROM interaction_logs WHERE tenant_id=$1 AND owner_id=$2 AND id=$3
                    AND state='complete' AND deleted_at IS NULL''',c.tenant,c.owner,rid)
                if row:
                    files=await db.fetch('SELECT file_id FROM interaction_files WHERE tenant_id=$1 AND owner_id=$2 AND interaction_id=$3',c.tenant,c.owner,rid)
                    parents=list(dict.fromkeys([*row['sovereign_source_ids'],*(x['file_id'] for x in files),*([row['parent_id']] if row['parent_id'] else [])]))
                    c.read_sources.add(rid)
                    return {'id':str(rid),'kind':'source.interaction','parents':[str(x) for x in parents],
                        'created_at':row['created_at'].isoformat(),'content_hash':None,
                        'metadata':{'conversation_id':str(row['conversation_id']),'state':'complete','encrypted_bytes':row['encrypted_bytes']}}
        raise RecordUnavailable('Record unavailable')

    async def get(self, rid, kind=None):
        c=self.ctx; rid=UUID(str(rid))
        async with scoped(c.pool,c.tenant) as db:
            if not await self._source_live(db,rid,lock=True):raise RecordUnavailable('Source or dependency unavailable')
            row=await db.fetchrow("SELECT * FROM sovereign_records WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND (state='active' OR (state='staged' AND task_id=$4 AND generation=$5))",c.tenant,c.owner,rid,c.task_id,c.generation)
            if row:
                if kind and row['kind']!=kind: raise RecordUnavailable('Record unavailable')
                value=await asyncio.to_thread(c.vault.open,row['envelope'],context(c.tenant,c.owner,rid,'sovereign'))
                c.read_sources.add(rid)
                return {'id':str(rid),'kind':row['kind'],**value,'parents':[str(x) for x in row['parents']], 'created_at':row['created_at'].isoformat()}
            if not kind or kind=='source.file':
                f=await db.fetchrow("SELECT id,mime_type,sha256,size_bytes,created_at FROM user_files WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND deleted_at IS NULL",c.tenant,c.owner,rid)
                if f:
                    c.read_sources.add(rid)
                    pages=await db.fetch('SELECT page,parsed_cipher FROM document_pages WHERE tenant_id=$1 AND owner_id=$2 AND file_id=$3 ORDER BY page',c.tenant,c.owner,rid)
                    parsed=[{'page':p['page'],'text':await asyncio.to_thread(c.vault.open,p['parsed_cipher'],context(c.tenant,c.owner,rid,f"page:{p['page']}"))} for p in pages]
                    return {'id':str(rid),'kind':'source.file','payload':{'pages':parsed,'text':'\n'.join(p['text'] for p in parsed),'sha256':f['sha256'],'mime_type':f['mime_type']},'metadata':{'size_bytes':f['size_bytes']},'parents':[],'created_at':f['created_at'].isoformat()}
            if not kind or kind=='source.interaction':
                r=await db.fetchrow("SELECT raw_cipher,response_cipher,compiled_cipher,pii_cipher,conversation_id,sovereign_source_ids,created_at FROM interaction_logs WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND state='complete' AND deleted_at IS NULL",c.tenant,c.owner,rid)
                if r:
                    c.read_sources.add(rid)
                    raw=await asyncio.to_thread(c.vault.open,r['raw_cipher'],context(c.tenant,c.owner,rid,'raw'))
                    response=await asyncio.to_thread(c.vault.open,r['response_cipher'],context(c.tenant,c.owner,rid,'response'))
                    compiled=await asyncio.to_thread(c.vault.open,r['compiled_cipher'],context(c.tenant,c.owner,rid,'compiled')) if r['compiled_cipher'] else None
                    pii=await asyncio.to_thread(c.vault.open,r['pii_cipher'],context(c.tenant,c.owner,rid,'pii')) if r['pii_cipher'] else {}
                    parents=[str(x) for x in r['sovereign_source_ids']]+list(raw.get('file_ids',[]))+([raw['parent_interaction_id']] if raw.get('parent_interaction_id') else [])
                    return {'id':str(rid),'kind':'source.interaction','payload':{'request':raw,'response':response['delivered'],'compiled':compiled,'pii':pii,'state':'complete'},'metadata':{'conversation_id':str(r['conversation_id'])},'parents':parents,'created_at':r['created_at'].isoformat()}
        raise RecordUnavailable('Record unavailable')

    async def list(self, kind, limit=100, payloads=False):
        c=self.ctx
        if not 1<=limit<=1000: raise ValueError('Invalid list limit')
        async with scoped(c.pool,c.tenant) as db:
            rows=await db.fetch("SELECT id,kind,created_at,parents FROM sovereign_records WHERE tenant_id=$1 AND owner_id=$2 AND kind=$3 AND (state='active' OR (state='staged' AND task_id=$5 AND generation=$6)) ORDER BY created_at DESC,id LIMIT $4",c.tenant,c.owner,kind,limit,c.task_id,c.generation)
            rows=[r for r in rows if await self._source_live(db,r['id'])]
        if payloads: return [await self.get(r['id']) for r in rows]
        return [{'id':str(r['id']),'kind':r['kind'],'created_at':r['created_at'].isoformat(),'parents':[str(x) for x in r['parents']]} for r in rows]

    async def erase(self, rid):
        c=self.ctx; rid=UUID(str(rid)); row=await self.get(rid)
        if row['kind'].startswith('source.'):
            raise ValueError('Use the source file or interaction deletion endpoint')
        async with scoped(c.pool,c.tenant) as db:
            await c.fence(db)
            n=await db.fetchval('SELECT revoke_sovereign_lineage($1,$2,$3)',c.tenant,c.owner,rid)
            await audit(db,c.tenant,c.owner,'sovereign.record.revoked',rid,{'descendants':n})
        c.read_sources.discard(rid)
        return n
