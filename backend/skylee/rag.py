from .db import scoped,vector
from .crypto import context

async def retrieve(pool,models,p,query,file_ids,limit=5):
    if not file_ids: return []
    qv=vector((await models.vectors([query],True))[0])
    async with scoped(pool,p.tenant) as c:
        rows=await c.fetch('''WITH dense AS (SELECT id,parent_id,row_number() OVER(ORDER BY embedding <=> $4::vector) AS r FROM child_chunks WHERE tenant_id=$1 AND owner_id=$2 AND file_id=ANY($3::uuid[]) ORDER BY embedding <=> $4::vector LIMIT 60),
        sparse AS (SELECT id,parent_id,row_number() OVER(ORDER BY ts_rank_cd(fts,plainto_tsquery('simple',$5)) DESC) AS r FROM child_chunks WHERE tenant_id=$1 AND owner_id=$2 AND file_id=ANY($3::uuid[]) AND fts@@plainto_tsquery('simple',$5) ORDER BY ts_rank_cd(fts,plainto_tsquery('simple',$5)) DESC LIMIT 60),
        fused AS (SELECT coalesce(dense.id,sparse.id) id,coalesce(dense.parent_id,sparse.parent_id) parent_id,coalesce(1.0/(60+dense.r),0)+coalesce(1.0/(60+sparse.r),0) score FROM dense FULL JOIN sparse ON dense.id=sparse.id),
        best AS (SELECT DISTINCT ON(parent_id) parent_id,score,id FROM fused ORDER BY parent_id,score DESC)
        SELECT p.id,p.file_id,p.page,p.ordinal,p.text_redacted,b.score,ch.text_redacted child FROM best b JOIN parent_chunks p ON p.tenant_id=$1 AND p.id=b.parent_id JOIN child_chunks ch ON ch.tenant_id=$1 AND ch.id=b.id JOIN user_files f ON f.tenant_id=p.tenant_id AND f.id=p.file_id AND f.state='ready' WHERE p.owner_id=$2 ORDER BY b.score DESC LIMIT 24''',p.tenant,p.user,file_ids,qv,query)
    if not rows: return []
    scores=await models.rank(query,[r['child'] for r in rows]); ranked=sorted(zip(rows,scores),key=lambda x:x[1],reverse=True)[:limit]
    selected=[]; seen=set()
    for row,score in ranked:
        selected.append({'parent_id':str(row['id']),'citation':f"[{row['file_id']}:{row['page']}:{row['ordinal']}]",'text':row['text_redacted'],'score':float(score)}); seen.add(row['id'])
    # Bounded adjacency expansion, restricted to the same owner and requested ready files.
    async with scoped(pool,p.tenant) as c:
        neighbors=await c.fetch('''SELECT DISTINCT p.id,p.file_id,p.page,p.ordinal,p.text_redacted FROM graph_edges e JOIN parent_chunks p ON p.tenant_id=e.tenant_id AND p.id=e.dst JOIN user_files f ON f.tenant_id=p.tenant_id AND f.id=p.file_id AND f.state='ready' WHERE e.tenant_id=$1 AND e.src=ANY($2::uuid[]) AND p.owner_id=$3 AND p.file_id=ANY($4::uuid[]) ORDER BY p.id LIMIT 2''',p.tenant,list(seen),p.user,file_ids)
    for row in neighbors:
        if row['id'] not in seen: selected.append({'parent_id':str(row['id']),'citation':f"[{row['file_id']}:{row['page']}:{row['ordinal']}]",'text':row['text_redacted'],'score':0.0})
    # Conservative character budget independent of upstream tokenizer; exact provider token budgeting is a deployment extension.
    total=0; result=[]
    for item in selected:
        total+=len(item['text'])
        if total>48000: break
        result.append(item)
    return result

async def examples(pool,models,vault,p,q):
    embedding=vector((await models.vectors([q],True))[0])
    async with scoped(pool,p.tenant) as c:
        rows=await c.fetch('''SELECT e.id,e.interaction_id,e.example_cipher FROM few_shot_examples e JOIN interaction_logs i ON i.tenant_id=e.tenant_id AND i.id=e.interaction_id WHERE e.tenant_id=$1 AND e.owner_id=$2 AND e.status='approved' AND i.state='complete' AND i.deleted_at IS NULL ORDER BY e.embedding <=> $3::vector LIMIT 3''',p.tenant,p.user,embedding)
        from types import SimpleNamespace
        from .sovereign.lineage import source_live
        scope=SimpleNamespace(tenant=p.tenant,owner=p.user)
        rows=[r for r in rows if await source_live(scope,c,r['interaction_id'],lock=True)]
    import asyncio
    return [{**await asyncio.to_thread(vault.open,r['example_cipher'],context(p.tenant,p.user,r['id'],'example')),
             'source_interaction_id':str(r['interaction_id'])} for r in rows]
