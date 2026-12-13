"""Query-aware candidate generation and traceable multi-channel ranking."""
import re, math, os, time
from dataclasses import dataclass, asdict
from .temporal import lookup, conflicts, query_date

VERSION='adaptive-rrf-v1'
@dataclass(frozen=True)
class Plan:
    mode:str
    dense:float
    sparse:float
    graph:float
    expand:bool
    version:str=VERSION


def plan(query,as_of=None):
    if as_of or query_date(query) or re.search(r'\b(history|historical|changed|timeline|previously|over time|relationship|related to)\b',query,re.I):return Plan('temporal',.8,1.0,1.6,True)
    if re.search(r'"[^"\n]+"|\b[A-Z]{2,}-?\d+\b|\b\d{3,}\b',query):return Plan('exact',.55,1.7,.5,False)
    if re.search(r'\b(compare|contrast|synthesize|across|difference|why|how)\b',query,re.I):return Plan('multi_evidence',1.2,1.0,1.0,True)
    return Plan('hybrid',1.0,1.0,.65,True)


def fuse(channels,weights,k=60):
    scores={}; items={}; provenance={}
    for name,rows in channels.items():
        seen=set()
        for rank,row in enumerate(rows,1):
            key=str(row['id'])
            if key in seen:continue
            seen.add(key);items.setdefault(key,row);scores[key]=scores.get(key,0)+weights[name]/(k+rank);provenance.setdefault(key,[]).append(name)
    return [(items[key],scores[key],provenance[key]) for key in sorted(scores,key=lambda x:(-scores[x],x))]


def freshness_half_life():
    raw=os.environ.get('SKYLEE_UPLOAD_FRESHNESS_DAYS','').strip()
    if not raw:return None
    value=float(raw)
    if not math.isfinite(value) or not 1<=value<=36500:raise ValueError('Invalid upload freshness half-life')
    return value


def apply_upload_freshness(candidates, timestamps, now, half_life):
    """Opt-in rank prior based on upload age, not fact validity or source truth.
    Retain conflict evidence and unknown dates; apply only to nonhistorical queries.
    """
    if not math.isfinite(now) or not math.isfinite(half_life) or half_life<=0:raise ValueError('Invalid freshness inputs')
    ordered=sorted(candidates,key=lambda x:(-x['score'],-x['rrf'],x['citation']))
    result=[]
    for rank,row in enumerate(ordered,1):
        stamp=timestamps.get(row['parent_id']); weight=1.
        if stamp is not None and math.isfinite(stamp) and stamp<=now and not row.get('conflict_evidence'):
            weight=max(.5,2**(-(now-stamp)/(86400*half_life)))
        # bounded multiplicative preference; ordinal ranks avoid treating logits as probability
        result.append(dict(row,score=weight/rank,original_cross_encoder_score=row['score'],upload_freshness_weight=weight))
    return sorted(result,key=lambda x:(-x['score'],-x['rrf'],x['citation']))


async def retrieve_adaptive(pool,models,p,query,file_ids,as_of=None,known_at=None,graph_query=None,graph_aliases=None):
    from ..db import scoped,vector
    strategy=plan(query,as_of); trace={'plan':asdict(strategy),'counts':{},'conflicting_groups':0,'candidate_count':0}
    if not file_ids:return [],trace
    as_of=as_of or query_date(query)
    async with scoped(pool,p.tenant) as c:
        # Search exact within the authorized attached documents. Unlike global ANN + filtering,
        # this cannot lose a small tenant's results simply because another tenant has closer vectors.
        common='''WITH eligible AS MATERIALIZED (SELECT ch.id child_id,ch.parent_id,ch.text_redacted child,ch.embedding,ch.fts FROM child_chunks ch JOIN user_files f ON f.tenant_id=ch.tenant_id AND f.id=ch.file_id AND f.owner_id=ch.owner_id AND f.state='ready' WHERE ch.tenant_id=$1 AND ch.owner_id=$2 AND ch.file_id=ANY($3::uuid[]) AND ($5::timestamptz IS NULL OR f.created_at<=$5))'''
        cols='''SELECT pc.id,pc.file_id,pc.page,pc.ordinal,pc.text_redacted, best.child FROM best JOIN parent_chunks pc ON pc.tenant_id=$1 AND pc.id=best.parent_id AND pc.owner_id=$2 ORDER BY best.distance,best.parent_id LIMIT 60'''
        sparse=await c.fetch(common+''', ranked AS (SELECT parent_id,child,-ts_rank_cd(fts,websearch_to_tsquery('simple',$4)) distance,row_number() OVER(PARTITION BY parent_id ORDER BY ts_rank_cd(fts,websearch_to_tsquery('simple',$4)) DESC,child_id) r FROM eligible WHERE fts@@websearch_to_tsquery('simple',$4)),best AS (SELECT * FROM ranked WHERE r=1) '''+cols,p.tenant,p.user,file_ids,query,known_at)
        if not sparse:
            # Bounded OR fallback; tokens are sanitized before creating the tsquery.
            words=list(dict.fromkeys(re.findall(r'[^\W_]+',query.casefold())))[:24]
            if words:
                loose=' OR '.join(words)
                sparse=await c.fetch(common+''', ranked AS (SELECT parent_id,child,-ts_rank_cd(fts,websearch_to_tsquery('simple',$4)) distance,row_number() OVER(PARTITION BY parent_id ORDER BY ts_rank_cd(fts,websearch_to_tsquery('simple',$4)) DESC,child_id) r FROM eligible WHERE fts@@websearch_to_tsquery('simple',$4)),best AS (SELECT * FROM ranked WHERE r=1) '''+cols,p.tenant,p.user,file_ids,loose,known_at)
                trace['lexical_relaxed']=True
        dense=[]
        if strategy.mode!='exact' or len(sparse)<8 or trace.get('lexical_relaxed'):
            qv=vector((await models.vectors([query],True))[0])
            dense=await c.fetch(common+''', ranked AS (SELECT parent_id,child,embedding <=> $4::vector distance, row_number() OVER(PARTITION BY parent_id ORDER BY embedding <=> $4::vector,child_id) r FROM eligible),best AS (SELECT * FROM ranked WHERE r=1) '''+cols,p.tenant,p.user,file_ids,qv,known_at)
        trace['dense_skipped']=strategy.mode=='exact' and len(sparse)>=8 and not trace.get('lexical_relaxed',False)
        assertions=await lookup(c,p,file_ids,graph_query or query,as_of,known_at)
        graph_ids=list(dict.fromkeys(x['parent_id'] for x in assertions))
        graph=await c.fetch('''SELECT pc.id,pc.file_id,pc.page,pc.ordinal,pc.text_redacted,left(pc.text_redacted,1800) child FROM parent_chunks pc JOIN user_files f ON f.tenant_id=pc.tenant_id AND f.id=pc.file_id AND f.owner_id=pc.owner_id AND f.state='ready' WHERE pc.tenant_id=$1 AND pc.owner_id=$2 AND pc.file_id=ANY($3::uuid[]) AND pc.id=ANY($4::uuid[]) ORDER BY pc.id''',p.tenant,p.user,file_ids,graph_ids) if graph_ids else []
    graph_notes={}
    for a in assertions:
        excerpt=a['excerpt']
        for alias,token in (graph_aliases or {}).items():excerpt=excerpt.replace(alias,token)
        graph_notes.setdefault(str(a['parent_id']),[]).append(excerpt)
    conflicting=conflicts(assertions); conflict_ids={str(x['parent_id']) for x in assertions if (x['subject'],x['predicate']) in conflicting}
    channels={'dense':dense,'sparse':sparse,'graph':graph}; trace['counts']={k:len(v) for k,v in channels.items()};trace['conflicting_groups']=len(conflicting)
    fused=fuse(channels,{'dense':strategy.dense,'sparse':strategy.sparse,'graph':strategy.graph}); trace['candidate_count']=len(fused)
    # Reserve a small slot for directly retrieved opposing claims; graph never bypasses scope.
    conflict_rows=[x for x in fused if str(x[0]['id']) in conflict_ids][:8]
    conflict_set={str(x[0]['id']) for x in conflict_rows}
    shortlist=conflict_rows+[x for x in fused if str(x[0]['id']) not in conflict_set][:32-len(conflict_rows)]
    if not shortlist:return [],trace
    scores=await models.rank(query,[r['child'] for r,_,_ in shortlist]); candidates=[]
    for (row,rrf,sources),score in zip(shortlist,scores):
        if not math.isfinite(float(score)):continue
        note=graph_notes.get(str(row['id']),[])[:4]
        text=row['text_redacted']+('\n[Source-linked dated assertions; entity labels may be pseudonyms]\n'+'\n'.join(note) if note else '')
        candidates.append({'parent_id':str(row['id']),'citation':f"[{row['file_id']}:{row['page']}:{row['ordinal']}]",'text':text,'score':float(score),'rrf':rrf,'channels':sources,'conflict_evidence':str(row['id']) in conflict_ids})
    candidates.sort(key=lambda x:(-x['score'],-x['rrf'],x['citation']))
    half_life=freshness_half_life()
    if half_life is not None and strategy.mode!='temporal' and known_at is None and candidates:
        from uuid import UUID
        async with scoped(pool,p.tenant) as c:
            stamps=await c.fetch("SELECT pc.id,extract(epoch FROM f.created_at)::float8 stamp FROM parent_chunks pc JOIN user_files f ON f.tenant_id=pc.tenant_id AND f.id=pc.file_id AND f.owner_id=pc.owner_id AND f.state='ready' WHERE pc.tenant_id=$1 AND pc.owner_id=$2 AND pc.file_id=ANY($3::uuid[]) AND pc.id=ANY($4::uuid[])",p.tenant,p.user,file_ids,[UUID(x['parent_id']) for x in candidates])
        candidates=apply_upload_freshness(candidates,{str(x['id']):x['stamp'] for x in stamps},time.time(),half_life)
        trace['upload_freshness']={'half_life_days':half_life,'scope':'upload age preference only','minimum_weight':.5}
    chosen=candidates[:12]; present={x['parent_id'] for x in chosen}
    # Preserve both sides of a possible conflict before packing; no fabricated reconciliation.
    for x in candidates[12:]:
        if x['conflict_evidence'] and x['parent_id'] not in present:chosen.append(x);present.add(x['parent_id'])
    if strategy.expand and chosen:
        from uuid import UUID
        async with scoped(pool,p.tenant) as c:
            rows=await c.fetch('''SELECT DISTINCT pc.id,pc.file_id,pc.page,pc.ordinal,pc.text_redacted FROM graph_edges e JOIN parent_chunks pc ON pc.tenant_id=e.tenant_id AND pc.id=e.dst JOIN user_files f ON f.tenant_id=pc.tenant_id AND f.id=pc.file_id AND f.owner_id=pc.owner_id AND f.state='ready' WHERE e.tenant_id=$1 AND e.src=ANY($2::uuid[]) AND pc.owner_id=$3 AND pc.file_id=ANY($4::uuid[]) AND NOT(pc.id=ANY($2::uuid[])) AND ($5::timestamptz IS NULL OR f.created_at<=$5) ORDER BY pc.id LIMIT 2''',p.tenant,[UUID(x['parent_id']) for x in chosen],p.user,file_ids,known_at)
        floor=min(x['score'] for x in chosen)-1
        for row in rows:chosen.append({'parent_id':str(row['id']),'citation':f"[{row['file_id']}:{row['page']}:{row['ordinal']}]",'text':row['text_redacted'],'score':floor,'rrf':0.,'channels':['adjacency'],'conflict_evidence':False})
    return chosen,trace
