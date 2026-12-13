from __future__ import annotations
import asyncio, hashlib, hmac, time
from datetime import datetime,timezone,timedelta
from dataclasses import dataclass, field
from uuid import UUID, uuid4, uuid5, NAMESPACE_URL
from ..crypto import canonical, context
from ..db import scoped, audit
from ..router import Run
from .store import Store, RecordUnavailable

SCOPES=frozenset({'memory','training','precompute','artifact_execution','simulation','shared_patterns','public_research','matching','desktop_sync'})

class ConsentRequired(PermissionError): pass
class LeaseLost(RuntimeError): pass
class BudgetExceeded(ValueError): pass

class BudgetRouter:
    """Local-only workflow inference with one shared call/token reservation budget."""
    def __init__(self, router, max_calls=6, max_tokens=16384, seconds=180):
        self.inner=router; self.calls=0; self.tokens=0; self.max_calls=max_calls
        self.max_tokens=max_tokens; self.deadline=time.monotonic()+seconds; self.runs=[]
        self.lock=asyncio.Lock(); self.parallel=asyncio.Semaphore(2)

    async def _reserve(self, messages, max_tokens, multiplicity=1):
        if not 1<=max_tokens<=4096 or len(canonical(messages))>512000:
            raise BudgetExceeded('Inference request exceeds workflow bounds')
        async with self.lock:
            if self.calls+multiplicity>self.max_calls or self.tokens+max_tokens*multiplicity>self.max_tokens or time.monotonic()>=self.deadline:
                raise BudgetExceeded('Workflow inference budget exhausted')
            self.calls+=multiplicity; self.tokens+=max_tokens*multiplicity

    async def complete(self,messages,tier=1,external=False,max_tokens=2048,run=None):
        if external: raise PermissionError('Workflow inference is local-only')
        await self._reserve(messages,max_tokens)
        run=run or Run(); self.runs.append(run)
        async with self.parallel, asyncio.timeout(max(.01,self.deadline-time.monotonic())):
            return await self.inner.complete(messages,tier,False,max_tokens,run)

    async def structured(self,messages,tier=1,external=False,max_tokens=2048,run=None,**kw):
        if external: raise PermissionError('Workflow inference is local-only')
        await self._reserve(messages,max_tokens,3)
        run=run or Run(); self.runs.append(run)
        async with self.parallel, asyncio.timeout(max(.01,self.deadline-time.monotonic())):
            return await self.inner.structured(messages,tier,False,max_tokens,run,**kw)

@dataclass
class ServiceContext:
    tenant: UUID
    owner: UUID
    settings: object
    models: object
    router: object
    vault: object
    pool: object
    storage: object
    task_id: UUID|None=None
    generation: UUID|None=None
    job_id: UUID|None=None
    consent_snapshot: dict=field(default_factory=dict)
    shared_sources: set=field(default_factory=set)
    read_sources: set=field(default_factory=set)
    pending_effects: list=field(default_factory=list)
    publication_deadlines: list=field(default_factory=list)

    def __post_init__(self):
        self.store=Store(self)

    def require_valid_until(self,deadline):
        if not isinstance(deadline,datetime) or deadline.tzinfo is None or deadline<=datetime.now(timezone.utc):
            raise ValueError('Workflow authorization deadline expired')
        self.publication_deadlines.append(deadline.astimezone(timezone.utc))

    async def require_consent(self,scope):
        if scope not in SCOPES: raise ValueError('Unknown consent scope')
        async with scoped(self.pool,self.tenant) as db:
            r=await db.fetchrow('SELECT enabled,revision FROM sovereign_consents WHERE tenant_id=$1 AND owner_id=$2 AND scope=$3',self.tenant,self.owner,scope)
        if not r or not r['enabled']: raise ConsentRequired(scope)
        if scope in self.consent_snapshot and self.consent_snapshot[scope]!=r['revision']:
            raise ConsentRequired('Consent changed during execution')
        self.consent_snapshot[scope]=r['revision']
        return r['revision']

    async def fence(self,db):
        for scope,revision in self.consent_snapshot.items():
            if not await db.fetchval('SELECT 1 FROM sovereign_consents WHERE tenant_id=$1 AND owner_id=$2 AND scope=$3 AND enabled AND revision=$4 FOR SHARE',self.tenant,self.owner,scope,revision):
                raise ConsentRequired('Consent changed during execution')
        if self.job_id:
            if not await db.fetchval("SELECT id FROM jobs WHERE id=$1 AND tenant_id=$2 AND owner_id=$3 AND status='running' AND lease_token=$4 AND lease_until>now() FOR SHARE",self.job_id,self.tenant,self.owner,self.generation):
                raise LeaseLost('Workflow lease lost')
            if not await db.fetchval("SELECT id FROM sovereign_tasks WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND state='running' AND generation=$4 FOR SHARE",self.tenant,self.owner,self.task_id,self.generation):
                raise LeaseLost('Workflow cancelled or superseded')
        if self.shared_sources:
            sources=await db.fetch('''SELECT s.id,s.record_id,s.owner_id FROM sovereign_contributions s
             JOIN sovereign_consents c ON (c.tenant_id,c.owner_id,c.scope)=(s.tenant_id,s.owner_id,s.scope)
             JOIN sovereign_records r ON (r.tenant_id,r.id)=(s.tenant_id,s.record_id)
             WHERE s.tenant_id=$1 AND s.id=ANY($2::uuid[]) AND s.withdrawn_at IS NULL
             AND c.enabled AND c.revision=s.consent_revision AND r.state='active' AND s.expires_at>now()
             FOR SHARE OF s,c,r''',self.tenant,list(self.shared_sources))
            if len(sources)!=len(self.shared_sources): raise ConsentRequired('Shared source withdrawn')
            from .lineage import source_live
            for source in sources:
                if not await source_live(self,db,source['record_id'],owner=source['owner_id'],lock=True):raise ConsentRequired('Shared ancestry withdrawn')
        for rid in self.read_sources:
            if not await self.store._source_live(db,rid,lock=True):
                raise RecordUnavailable('Source withdrawn during execution')
        if self.publication_deadlines:
            now=await db.fetchval('SELECT clock_timestamp()')
            if now>=min(self.publication_deadlines):
                raise ValueError('Workflow authorization deadline expired')

    async def file_bytes(self,file_id):
        async with scoped(self.pool,self.tenant) as db:
            row=await db.fetchrow('SELECT * FROM user_files WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND deleted_at IS NULL',self.tenant,self.owner,UUID(str(file_id)))
        if not row: raise RecordUnavailable('File unavailable')
        if row['size_bytes']>52428800: raise ValueError('File exceeds workflow limit')
        return await asyncio.to_thread(self.storage.download,row)

    def contributor_id(self,owner):
        return hmac.new(self.settings.graph_link_key,canonical(['v3-contributor',str(self.tenant),str(owner)]),hashlib.sha256).hexdigest()[:32]

    async def publish(self,record_id,scope,fields):
        if scope not in ('matching','shared_patterns'): raise ValueError('Invalid publication scope')
        revision=await self.require_consent(scope)
        await self.store.get(record_id)
        # Only these user-reviewed selected fields can enter the cross-owner registry.
        allowed={'public_text','tags','time','observed_at','need','offer','title','domain','timestamp','type','source_basis','fact_verified','expires_at'}
        if set(fields)-allowed or len(canonical(fields))>20000:
            raise ValueError('Publication contains unapproved fields or exceeds size limit')
        cid=uuid4()
        expires=datetime.fromisoformat(fields['expires_at']) if fields.get('expires_at') else datetime.now(timezone.utc)+timedelta(days=90)
        if expires.tzinfo is None or expires<=datetime.now(timezone.utc):raise ValueError('Publication expiry is invalid')
        envelope=await asyncio.to_thread(self.vault.seal,fields,context(self.tenant,self.owner,cid,'contribution'))
        async with scoped(self.pool,self.tenant) as db:
            await self.fence(db)
            await db.execute('''INSERT INTO sovereign_contributions(tenant_id,id,owner_id,scope,record_id,envelope,consent_revision,expires_at)
              VALUES($1,$2,$3,$4,$5,$6,$7,$8)''',self.tenant,cid,self.owner,scope,UUID(str(record_id)),envelope,revision,expires)
            await audit(db,self.tenant,self.owner,'sovereign.contribution.published',cid,{'scope':scope})
        return {'id':str(cid),'contributor_id':self.contributor_id(self.owner),'fields':fields}

    async def shared_list(self,scope,limit=100):
        if scope not in ('matching','shared_patterns') or not 1<=limit<=1000: raise ValueError('Invalid registry request')
        await self.require_consent(scope)
        async with scoped(self.pool,self.tenant) as db:
            rows=await db.fetch('''SELECT s.* FROM sovereign_contributions s
                JOIN sovereign_records r ON (r.tenant_id,r.id)=(s.tenant_id,s.record_id)
                JOIN sovereign_consents c ON (c.tenant_id,c.owner_id,c.scope)=(s.tenant_id,s.owner_id,s.scope)
                WHERE s.tenant_id=$1 AND s.scope=$2 AND s.withdrawn_at IS NULL AND r.state='active'
                AND c.enabled AND c.revision=s.consent_revision AND s.expires_at>now() ORDER BY s.created_at DESC LIMIT $3''',self.tenant,scope,limit)
            from .lineage import source_live
            rows=[r for r in rows if await source_live(self,db,r['record_id'],owner=r['owner_id'],lock=True)]
            await audit(db,self.tenant,self.owner,'sovereign.registry.read',metadata={'scope':scope,'count':len(rows)})
        return [await self._shared_value(r) for r in rows]

    async def _shared_value(self,row):
        self.require_valid_until(row['expires_at'])
        self.shared_sources.add(row['id'])
        fields=await asyncio.to_thread(self.vault.open,row['envelope'],context(self.tenant,row['owner_id'],row['id'],'contribution'))
        return {'id':str(row['id']),'contributor_id':self.contributor_id(row['owner_id']),'fields':fields,'created_at':row['created_at'].isoformat()}

    async def shared_get(self,rid,scope):
        await self.require_consent(scope)
        async with scoped(self.pool,self.tenant) as db:
            row=await db.fetchrow('''SELECT s.* FROM sovereign_contributions s
              JOIN sovereign_records r ON (r.tenant_id,r.id)=(s.tenant_id,s.record_id)
              JOIN sovereign_consents c ON (c.tenant_id,c.owner_id,c.scope)=(s.tenant_id,s.owner_id,s.scope)
              WHERE s.tenant_id=$1 AND s.id=$2 AND s.scope=$3 AND s.withdrawn_at IS NULL
              AND c.enabled AND c.revision=s.consent_revision AND r.state='active' AND s.expires_at>now() ''',self.tenant,UUID(str(rid)),scope)
            from .lineage import source_live
            if row and not await source_live(self,db,row['record_id'],owner=row['owner_id'],lock=True):row=None
        if not row: raise RecordUnavailable('Contribution unavailable')
        return await self._shared_value(row)

    async def propose_match(self,offer_a,offer_b,summary):
        await self.require_consent('matching')
        a,b=sorted([UUID(str(offer_a)),UUID(str(offer_b))])
        mid=uuid5(NAMESPACE_URL,f'skylee-match:{self.tenant}:{a}:{b}')
        if a==b or len(canonical(summary))>20000: raise ValueError('Invalid match')
        await self.shared_get(a,'matching'); await self.shared_get(b,'matching')
        async with scoped(self.pool,self.tenant) as db:
            await self.fence(db)
            owners=await db.fetch('SELECT owner_id FROM sovereign_contributions WHERE tenant_id=$1 AND id=ANY($2::uuid[]) FOR SHARE',self.tenant,[a,b])
            if len({r['owner_id'] for r in owners})!=2 or self.owner not in {r['owner_id'] for r in owners}:
                raise PermissionError('Only a party to two distinct offers can propose a match')
        envelope=await asyncio.to_thread(self.vault.seal,summary,context(self.tenant,self.owner,mid,'match'))
        self.pending_effects.append(('propose',mid,a,b,envelope))
        return mid

    async def match_accept(self,proposal_id):
        await self.require_consent('matching'); mid=UUID(str(proposal_id))
        async with scoped(self.pool,self.tenant) as db:
            row=await db.fetchrow('SELECT * FROM sovereign_matches WHERE tenant_id=$1 AND id=$2',self.tenant,mid)
            if not row:raise RecordUnavailable('Match unavailable')
            owners=await db.fetch('SELECT owner_id FROM sovereign_contributions WHERE tenant_id=$1 AND id=ANY($2::uuid[])',self.tenant,[row['offer_a'],row['offer_b']])
            if self.owner not in {r['owner_id'] for r in owners}:raise RecordUnavailable('Match unavailable')
        await self.shared_get(row['offer_a'],'matching');await self.shared_get(row['offer_b'],'matching')
        self.pending_effects.append(('accept',mid))
        return {'id':str(mid),'status':'pending_commit','accepted':False,'participants':[]}

    async def crypto_claim(self,namespace,nonce,digest,record_id):
        from .frontier_state import claim
        return await claim(self,namespace,nonce,digest,record_id)

    async def threshold_register(self,vault_id,record_id,package_hash,policy):
        from .frontier_state import register
        return await register(self,vault_id,record_id,package_hash,policy)

    async def threshold_transition(self,vault_id,expected_revision,action,parameters):
        from .frontier_state import transition
        return await transition(self,vault_id,expected_revision,action,parameters)

    async def commit_effects(self,db,result):
        for effect in self.pending_effects:
            if effect[0]=='propose':
                _,mid,a,b,envelope=effect
                await db.execute('INSERT INTO sovereign_matches(tenant_id,id,offer_a,offer_b,proposer,summary_cipher)\n                  VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(tenant_id,offer_a,offer_b) DO NOTHING',self.tenant,mid,a,b,self.owner,envelope)
            elif effect[0]=='accept':
                mid=effect[1]
                row=await db.fetchrow('SELECT * FROM sovereign_matches WHERE tenant_id=$1 AND id=$2 FOR UPDATE',self.tenant,mid)
                if not row:raise RecordUnavailable('Match unavailable')
                rows=await db.fetch('SELECT id,owner_id FROM sovereign_contributions WHERE tenant_id=$1 AND id=ANY($2::uuid[]) FOR SHARE',self.tenant,[row['offer_a'],row['offer_b']])
                owners={r['id']:r['owner_id'] for r in rows}
                if len(owners)!=2 or self.owner not in owners.values():raise RecordUnavailable('Match unavailable')
                which='accepted_a' if owners[row['offer_a']]==self.owner else 'accepted_b'
                updated=await db.fetchrow(f'UPDATE sovereign_matches SET {which}=true WHERE tenant_id=$1 AND id=$2 RETURNING accepted_a,accepted_b',self.tenant,mid)
                both=updated['accepted_a'] and updated['accepted_b']
                result={**result,'id':str(mid),'accepted':True,'status':'mutual' if both else 'pending_other_party','participants':[str(v) for v in owners.values()] if both else []}
                await audit(db,self.tenant,self.owner,'sovereign.match.accepted',mid,{'mutual':both})
            elif effect[0] in ('crypto_claim','threshold_register','threshold_transition'):
                from .frontier_state import commit
                result=await commit(self,db,effect,result)
            elif effect[0].startswith('assurance_'):
                from .assurance_state import commit
                result=await commit(self,db,effect,result)
            elif effect[0].startswith('market_'):
                from .market_state import commit
                result=await commit(self,db,effect,result)
            elif effect[0].startswith('royalty_'):
                from .royalty_state import commit
                result=await commit(self,db,effect,result)
            else:
                raise ValueError('Unknown staged workflow side effect')
        return result

def from_state(s,p,**kw):
    return ServiceContext(p.tenant,p.user,s.settings,s.models,BudgetRouter(s.router),s.vault,s.pool,s.storage,**kw)
