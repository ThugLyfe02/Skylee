"""Encrypted CAS state and append-only receipts, committed with task publication."""
from __future__ import annotations

import asyncio

from ..crypto import context
from ..db import audit,scoped
from .common import ConsentRequired
from .frontier_common import sha
from .store import RecordUnavailable


async def read(ctx,identifier):
    async with scoped(ctx.pool,ctx.tenant) as db:
        row=await db.fetchrow("SELECT * FROM discovery_markets WHERE tenant_id=$1 AND owner_id=$2 AND id=$3",ctx.tenant,ctx.owner,identifier)
    if not row: raise RecordUnavailable("Market unavailable")
    if row['status']=='retired' or row['state_cipher'] is None: raise RecordUnavailable("Market state has been retired")
    revision=await ctx.require_consent("memory")
    if row["consent_revision"]!=revision: raise ConsentRequired("Original market consent has changed")
    await ctx.store.describe(row["record_id"])
    if len(row["state_cipher"])>262144: raise ValueError("Market state exceeds its encrypted admission bound")
    state=await asyncio.to_thread(ctx.vault.open,row["state_cipher"],context(ctx.tenant,ctx.owner,identifier,"market-state"))
    if sha(state)!=row["state_sha256"] or state["revision"]!=row["revision"] or state["status"]!=row["status"]:
        raise ValueError("Market state integrity mismatch")
    return row,state


async def stage_open(ctx,identifier,record_id,state):
    cipher=await asyncio.to_thread(ctx.vault.seal,state,context(ctx.tenant,ctx.owner,identifier,"market-state"))
    ctx.pending_effects.append(("market_open",identifier,record_id,state,cipher))


async def stage_update(ctx,row,old,new,record_id,request):
    cipher=await asyncio.to_thread(ctx.vault.seal,new,context(ctx.tenant,ctx.owner,row["id"],"market-state"))
    ctx.pending_effects.append(("market_update",row["id"],row["record_id"],row["latest_record_id"],old,new,cipher,record_id,request))


async def commit(ctx,db,effect,result):
    from .markets import Open,Trade,apply_trade,resolve
    action=effect[0]
    if action=="market_open":
        _,identifier,record_id,state,cipher=effect
        model=Open.model_validate(state["definition"]); definition_hash=sha(state["definition"])
        inserted=await db.fetchval('''INSERT INTO discovery_markets(tenant_id,owner_id,id,record_id,latest_record_id,definition_sha256,
          consent_revision,closes_at,state_cipher,state_sha256)
          SELECT $1,$2,$3,$4,$4,$5,$6,$7,$8,$9 WHERE $7::timestamptz>clock_timestamp() RETURNING id''',
          ctx.tenant,ctx.owner,identifier,record_id,definition_hash,ctx.consent_snapshot["memory"],model.closes_at,cipher,sha(state))
        if inserted!=identifier: raise ValueError("Market trading window expired before publication")
        await db.execute("INSERT INTO discovery_market_events(tenant_id,owner_id,market_id,revision,record_id,state_sha256,action) VALUES($1,$2,$3,1,$4,$5,'opened')",ctx.tenant,ctx.owner,identifier,record_id,sha(state))
        await audit(db,ctx.tenant,ctx.owner,"market.opened",identifier,{"revision":1})
        return result
    identifier=effect[1]
    row=await db.fetchrow("SELECT * FROM discovery_markets WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 FOR UPDATE",ctx.tenant,ctx.owner,identifier)
    if not row: raise RecordUnavailable("Market unavailable")
    if row["consent_revision"]!=ctx.consent_snapshot.get("memory"): raise ConsentRequired("Market consent changed")
    if action=="market_snapshot":
        if row["revision"]!=effect[2] or row["state_sha256"]!=effect[3]: raise ValueError("Market changed before report publication")
        return result
    _,_,root_record,previous_record,old,new,cipher,record_id,request=effect
    if row["record_id"]!=root_record or row["latest_record_id"]!=previous_record or row["revision"]!=old["revision"] or row["state_sha256"]!=sha(old) or row["status"]!="open":
        raise ValueError("Concurrent market update; reload the market revision")
    clock=await db.fetchval("SELECT clock_timestamp()")
    if isinstance(request,Trade):
        if clock>=row["closes_at"]: raise ValueError("Market closed while waiting for the state lock")
        replay,_=apply_trade(old,request); action_name="traded"
    else:
        if clock<row["closes_at"]: raise ValueError("Market resolution window has not opened")
        replay,_=resolve(old,request,new["resolution"]["evidence"]); action_name="resolved"
    if sha(replay)!=sha(new): raise ValueError("Market transition replay mismatch")
    updated=await db.fetchval('''UPDATE discovery_markets SET revision=$4,status=$5,state_cipher=$6,state_sha256=$7,latest_record_id=$8
      WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND revision=$9 AND
       CASE WHEN $5='open' THEN clock_timestamp()<closes_at ELSE clock_timestamp()>=closes_at END RETURNING revision''',
       ctx.tenant,ctx.owner,identifier,new["revision"],new["status"],cipher,sha(new),record_id,old["revision"])
    if updated!=new["revision"]: raise ValueError("Market transition lost its revision/time fence")
    await db.execute("INSERT INTO discovery_market_events(tenant_id,owner_id,market_id,revision,record_id,state_sha256,action) VALUES($1,$2,$3,$4,$5,$6,$7)",ctx.tenant,ctx.owner,identifier,new["revision"],record_id,sha(new),action_name)
    await audit(db,ctx.tenant,ctx.owner,"market."+action_name,identifier,{"revision":new["revision"]})
    return result
