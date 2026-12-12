"""Conservative, source-linked assertions. Only explicit dates/intervals are indexed.
Document claims are not promoted to facts. No inferred validity intervals.
"""
from dataclasses import dataclass
from datetime import date
import re, unicodedata

VERSION='explicit-temporal-v2'
# Deliberately narrow grammar: [As of DATE, SUBJECT's ATTRIBUTE was VALUE.]
# or [From DATE to DATE, SUBJECT's ATTRIBUTE was VALUE.]
PATTERN=re.compile(r"(?im)^\s*(?:As of (?P<point>\d{4}-\d{2}-\d{2})|From (?P<start>\d{4}-\d{2}-\d{2}) to (?P<end>\d{4}-\d{2}-\d{2}))\s*,\s*(?P<subject>[^\n,;]{1,100}?)(?:'s|’s)\s+(?P<predicate>[^\n,;]{1,70}?)\s+(?:was|is)\s+(?P<object>[^\n;]{1,200}?)\s*\.?\s*$")

def normalize(s): return ' '.join(unicodedata.normalize('NFKC',s).casefold().split())

@dataclass(frozen=True)
class Assertion:
    subject: str
    predicate: str
    object: str
    valid_from: date
    valid_to: date  # inclusive; point observations cover one date only
    excerpt: str


def extract(text, limit=64):
    result=[]
    for m in PATTERN.finditer(text):
        try:
            start=date.fromisoformat(m['point'] or m['start']); end=date.fromisoformat(m['point'] or m['end'])
        except ValueError: continue
        if end<start: continue
        # Avoid interpreting redaction markers as stable entity identities.
        if '[' in m['subject'] or '[' in m['predicate'] or '[' in m['object']: continue
        subject,predicate,obj=(normalize(m[x]).rstrip('.') for x in ('subject','predicate','object'))
        if subject and predicate and obj: result.append(Assertion(subject,predicate,obj,start,end,m.group(0).strip()))
        if len(result)>=limit: break
    return result


def conflicts(rows):
    """Potential conflicts: different literal values for same attribute, overlapping asserted dates.
    Not a logical contradiction detector (multivalued attributes and units need domain semantics).
    """
    groups={}
    for r in rows: groups.setdefault((r['subject'],r['predicate']),[]).append(r)
    return [key for key, items in groups.items() if any(a['object_value']!=b['object_value'] and a['valid_from']<=b['valid_to'] and b['valid_from']<=a['valid_to'] for idx,a in enumerate(items) for b in items[idx+1:])]


def query_date(query):
    m=re.search(r'\bas of (\d{4}-\d{2}-\d{2})\b',query,re.I)
    if not m: return None
    try: return date.fromisoformat(m[1])
    except ValueError: return None


async def index_parents(c, parents):
    rows=[]
    for t,pid,f,u,page,ordinal,text,hash_ in parents:
        for a in extract(text): rows.append((t,u,f,pid,a.subject,a.predicate,a.object,a.valid_from,a.valid_to,a.excerpt,VERSION))
    if rows:
        await c.executemany('''INSERT INTO temporal_assertions(tenant_id,owner_id,file_id,parent_id,subject,predicate,object_value,valid_from,valid_to,excerpt,extractor_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING''',rows)


async def lookup(c,p,file_ids,query,as_of=None,known_at=None,limit=64):
    if not file_ids:return []
    common='''SELECT a.*, pc.page,pc.ordinal FROM temporal_assertions a
        JOIN user_files f ON f.tenant_id=a.tenant_id AND f.id=a.file_id AND f.owner_id=a.owner_id AND f.state='ready'
        JOIN parent_chunks pc ON pc.tenant_id=a.tenant_id AND pc.id=a.parent_id AND pc.owner_id=a.owner_id AND pc.file_id=a.file_id
        WHERE a.tenant_id=$1 AND a.owner_id=$2 AND a.file_id=ANY($3::uuid[])
        AND ($4::date IS NULL OR $4 BETWEEN a.valid_from AND a.valid_to)
        AND ($5::timestamptz IS NULL OR a.observed_at <= $5)'''
    seeds=await c.fetch(common+" AND (strpos(' '||$6||' ',' '||a.subject||' ')>0 OR strpos($6,a.subject)>0 OR a.fts @@ plainto_tsquery('simple',$6)) ORDER BY a.observed_at DESC,a.id LIMIT $7",p.tenant,p.user,file_ids,as_of,known_at,normalize(query),max(1,limit//2))
    if not seeds:return []
    # One additional hop across exact subject/object labels; bounded and scoped at every edge.
    # Restrict expansion to entity pseudonyms, avoiding high-degree literal values such as 'true'.
    labels=sorted({r[k] for r in seeds for k in ('subject','object_value') if r[k].startswith('entity_')})[:32]
    if not labels:return list(seeds)
    neighbors=await c.fetch(common+" AND (a.subject=ANY($6::text[]) OR a.object_value=ANY($6::text[])) AND NOT(a.id=ANY($7::uuid[])) ORDER BY a.observed_at DESC,a.id LIMIT $8",p.tenant,p.user,file_ids,as_of,known_at,labels,[r['id'] for r in seeds],max(1,limit-len(seeds)))
    return [*seeds,*neighbors]
