"""Deterministic policy-constrained model market and shared compute admission."""
import asyncio, hashlib, json, math, secrets
from .context import message_units

VERSION='market-v1'
# Redis server time avoids clock skew across application hosts. Leases expire after the hard call deadline.
ACQUIRE='''local tm=redis.call('TIME'); local now=tonumber(tm[1])*1000+math.floor(tonumber(tm[2])/1000); redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',now); if redis.call('ZCARD',KEYS[1])>=tonumber(ARGV[1]) then return 0 end; redis.call('ZADD',KEYS[1],now+tonumber(ARGV[2]),ARGV[3]); redis.call('PEXPIRE',KEYS[1],tonumber(ARGV[2])+1000); return 1'''


def fingerprint(provider):
    return hashlib.sha256(json.dumps(provider.model_dump(mode='json'),sort_keys=True,separators=(',',':')).encode()).hexdigest()


def estimated_cost(provider,input_units,output_tokens):
    if provider.kind=='local':return None # local compute has a cost, even if there is no API invoice
    if provider.input_usd_per_million is None or provider.output_usd_per_million is None:return None
    return (input_units*provider.input_usd_per_million+output_tokens*provider.output_usd_per_million)/1e6


def context_capacity(providers,tier,external,max_tokens):
    eligible=[p.context_tokens for p in providers if p.tier>=tier and p.authorized() and (external or p.kind=='local')]
    if not eligible: raise ValueError('no authorized context capacity')
    return max(0,min(eligible)-max_tokens-512)


def rank_candidates(providers,tier,external,messages,max_tokens,qualifications=None,pinned=None,max_estimated_usd=None,latencies=None):
    quality=qualifications or {}; input_units=message_units(messages); ranked=[]
    for p in providers:
        if p.tier<tier or not p.authorized() or (not external and p.kind!='local') or (pinned and p.name!=pinned):continue
        if input_units+max_tokens+512>p.context_tokens:continue
        cost=estimated_cost(p,input_units,max_tokens)
        if max_estimated_usd is not None and p.kind!='local' and (cost is None or not math.isfinite(cost) or cost>max_estimated_usd):continue
        q=quality.get(fingerprint(p));
        # Prefer matching tier and local execution. Verified workload score only compares qualified providers.
        # No exploration on production requests; unqualified fallbacks must be operator registered.
        latency=(latencies or {}).get(p.name,float('inf'))
        if not math.isfinite(latency) or latency<=0:latency=float('inf')
        key=(p.tier, p.kind!='local', q is None, -(q or 0), cost if cost is not None else float('inf'),latency,p.name)
        ranked.append((key,p))
    return [p for _,p in sorted(ranked,key=lambda x:x[0])]


class ComputeAdmission:
    def __init__(self,redis,providers): self.redis=redis;self.providers=providers
    def key(self,p):
        return 'compute:lease:'+hashlib.sha256(p.base_url.encode()).hexdigest()[:24]
    async def acquire(self,p):
        key=self.key(p);ticket=secrets.token_hex(16)
        # Shared endpoint budget: most conservative configured cap for all models on that endpoint.
        cap=min(x.max_parallel for x in self.providers if x.base_url==p.base_url)
        try:
            ok=await asyncio.wait_for(self.redis.eval(ACQUIRE,1,key,cap,300000,ticket),.25)
        except Exception:return None # Fail closed rather than overload a shared inference pool.
        return (key,ticket) if ok==1 else None
    async def release(self,lease):
        try:await asyncio.wait_for(self.redis.zrem(*lease),.25)
        except Exception:pass # bounded lease TTL recovery


async def approved_quality(pool,tenant,tier):
    from ..db import scoped
    from .context import VERSION as pack_version
    from .retrieval import VERSION as retrieval_version, freshness_half_life
    if freshness_half_life() is not None:return {}  # not qualified against the historical benchmark
    from .epistemic import VERSION as evidence_version
    async with scoped(pool,tenant) as c:
        if await c.fetchval("SELECT 1 FROM prompt_versions WHERE tenant_id=$1 AND state='active' AND instructions<>''",tenant):return {}
        rows=await c.fetch('''SELECT q.provider_digest,q.quality,r.candidate_config FROM model_qualifications q JOIN counterfactual_runs r ON r.tenant_id=q.tenant_id AND r.id=q.run_id WHERE q.tenant_id=$1 AND q.tier=$2 AND q.expires_at>now() AND r.qualified''',tenant,tier)
    return {r['provider_digest']:float(r['quality']) for r in rows if r['candidate_config'].get('packing_policy')==pack_version and r['candidate_config'].get('retrieval_policy')==retrieval_version and r['candidate_config'].get('evidence_policy')==evidence_version}
