"""Durable V5 privacy accounting and approval-bound external-task state."""
from __future__ import annotations

import asyncio
from uuid import UUID, uuid4, uuid5, NAMESPACE_URL

from ..crypto import canonical, context, digest
from ..db import audit, scoped
from .store import RecordUnavailable


async def selected_file(ctx,record_id,mimes,maximum,expected=None):
    """Admit identity, MIME, size and optional commitment before object download."""
    rid=UUID(str(record_id));before=await ctx.store.describe(rid,"source.file")
    metadata=before.get("metadata",{})
    if (metadata.get("mime_type") not in mimes or type(metadata.get("size_bytes")) is not int
            or not 0<metadata["size_bytes"]<=maximum or expected is not None and metadata.get("sha256")!=expected):
        raise ValueError("Selected file MIME, size or digest is outside this operation's contract")
    raw=await ctx.file_bytes(rid)
    if len(raw)!=metadata["size_bytes"] or digest(raw)!=metadata.get("sha256"):
        raise ValueError("Selected file differs from its committed identity")
    if await ctx.store.describe(rid,"source.file")!=before:raise RecordUnavailable("File changed during read")
    return raw,metadata


async def read_private(ctx, record_id, kind, maximum=512*1024):
    """Bounded owner-private read for records intentionally excluded from LLM evidence."""
    rid = UUID(str(record_id))
    descriptor = await ctx.store.describe(rid, kind)
    size = descriptor.get("metadata", {}).get("encrypted_bytes")
    if (descriptor.get("id") != str(rid) or descriptor.get("kind") != kind
            or type(size) is not int or not 0 < size <= 4*((maximum+2)//3)+65536):
        raise ValueError("Private record exceeds its metadata admission budget")
    record = await ctx.store.get(rid, kind)
    value = {"payload": record["payload"], "metadata": record.get("metadata", {})}
    raw = canonical(value)
    if (record.get("id") != str(rid) or record.get("kind") != kind or len(raw) > maximum
            or digest(raw) != descriptor.get("content_hash") or record.get("parents", []) != descriptor.get("parents", [])):
        raise ValueError("Private record identity, lineage or commitment changed")
    if await ctx.store.describe(rid, kind) != descriptor:
        raise RecordUnavailable("Private source changed during reading")
    return record


async def _record(ctx, db, kind, payload, parents):
    """Publish a DP result in the caller's accounting transaction, not a second connection."""
    rid, value = uuid4(), {"payload": payload, "metadata": {}}
    raw = canonical(value)
    if len(raw) > 512*1024: raise ValueError("Assurance result exceeds its bound")
    blob = await asyncio.to_thread(ctx.vault.seal, value, context(ctx.tenant,ctx.owner,rid,"sovereign"))
    for parent in parents:
        if not await ctx.store._source_live(db, parent, lock=True):
            raise RecordUnavailable("Privacy source was withdrawn")
    await db.execute('''INSERT INTO sovereign_records
      (tenant_id,id,owner_id,kind,envelope,content_hash,parents,shared_parents,consent_scopes,task_id,generation,state)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)''', ctx.tenant,rid,ctx.owner,kind,blob,digest(raw),parents,
      list(ctx.shared_sources),list(ctx.consent_snapshot),ctx.task_id,ctx.generation,"staged" if ctx.task_id else "active")
    ctx.read_sources.add(rid)
    return rid


async def _dp(ctx, db, effect):
    from .privacy_lab import enrolled, make_release
    _, enrolled_policy, file_id, counts, epsilon = effect
    policy = enrolled(ctx, UUID(enrolled_policy["dataset_id"]))
    if policy.model_dump(mode="json") != enrolled_policy:
        raise ValueError("Privacy cohort enrollment changed")
    binding = policy.fingerprint()
    query_hash = digest(canonical(["bounded-exponential-histogram-v1", str(policy.dataset_id), epsilon]))
    await db.execute('''INSERT INTO assurance_dp_budgets(tenant_id,owner_id,dataset_id,binding_sha256,budget_micros)
      VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING''',ctx.tenant,ctx.owner,policy.dataset_id,binding,policy.epsilon_budget_micros)
    budget = await db.fetchrow('''SELECT * FROM assurance_dp_budgets
      WHERE tenant_id=$1 AND owner_id=$2 AND dataset_id=$3 FOR UPDATE''',ctx.tenant,ctx.owner,policy.dataset_id)
    if not budget or budget["binding_sha256"] != binding or budget["budget_micros"] != policy.epsilon_budget_micros:
        raise ValueError("Dataset identity is already bound to a different immutable privacy policy")
    members=sorted(policy.public_members,key=str)
    await db.execute('''INSERT INTO assurance_dp_members(tenant_id,owner_id,member_id,dataset_id)
      SELECT $1,$2,member_id,$4 FROM unnest($3::uuid[]) AS member_id ORDER BY member_id
      ON CONFLICT DO NOTHING''',ctx.tenant,ctx.owner,members,policy.dataset_id)
    enrolled_count=await db.fetchval('''SELECT count(*) FROM assurance_dp_members
      WHERE tenant_id=$1 AND owner_id=$2 AND member_id=ANY($3::uuid[]) AND dataset_id=$4''',
      ctx.tenant,ctx.owner,members,policy.dataset_id)
    if enrolled_count!=len(members):
        raise ValueError("A contributor is already bound to another lifetime privacy ledger")
    prior = await db.fetchrow('''SELECT record_id FROM assurance_dp_releases
      WHERE tenant_id=$1 AND owner_id=$2 AND dataset_id=$3 AND query_sha256=$4''',ctx.tenant,ctx.owner,policy.dataset_id,query_hash)
    if prior:
        rid = prior["record_id"]
        if not await ctx.store._source_live(db,rid,lock=True): raise RecordUnavailable("Prior privacy release unavailable")
        row = await db.fetchrow('''SELECT envelope FROM sovereign_records
          WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND state='active' FOR SHARE''',ctx.tenant,ctx.owner,rid)
        if not row or not row["envelope"]: raise RecordUnavailable("Prior privacy release unavailable")
        value = await asyncio.to_thread(ctx.vault.open,row["envelope"],context(ctx.tenant,ctx.owner,rid,"sovereign"))
        ctx.read_sources.add(rid)
        return {"record_id": str(rid), "reused_release": True, **value["payload"]}
    spent = await db.fetchval('''UPDATE assurance_dp_budgets SET spent_micros=spent_micros+$4
      WHERE tenant_id=$1 AND owner_id=$2 AND dataset_id=$3 AND spent_micros+$4<=budget_micros
      RETURNING spent_micros''',ctx.tenant,ctx.owner,policy.dataset_id,epsilon)
    if spent is None: raise ValueError("Dataset privacy budget exhausted")
    result = await asyncio.to_thread(make_release, counts, policy.bin_edges, epsilon, str(policy.dataset_id))
    result["accounting"] = {"epsilon_micros_charged": epsilon, "spent_micros_at_release": spent,
                            "budget_micros": policy.epsilon_budget_micros, "composition": "sequential_sum"}
    rid = await _record(ctx,db,"privacy.benchmark",result,[UUID(str(file_id))])
    await db.execute('''INSERT INTO assurance_dp_releases(tenant_id,owner_id,dataset_id,query_sha256,epsilon_micros,record_id)
      VALUES($1,$2,$3,$4,$5,$6)''',ctx.tenant,ctx.owner,policy.dataset_id,query_hash,epsilon,rid)
    await audit(db,ctx.tenant,ctx.owner,"privacy.benchmark.released",rid,{"epsilon_micros":epsilon})
    return {"record_id":str(rid),"reused_release":False,**result}


async def reserve_dispatch(ctx, approval_id, policy, request, expires_at):
    """Commit an uncertain-outcome intent BEFORE sending. Existing intents never resend."""
    approval_id = UUID(str(approval_id))
    dispatch_id = uuid5(NAMESPACE_URL,"skylee-bounty-v5:"+str(ctx.tenant)+":"+str(ctx.owner)+":"+str(approval_id))
    if request["dispatch_id"] != str(dispatch_id): raise ValueError("Dispatch identity mismatch")
    request_hash = digest(canonical(request))
    sealed = await asyncio.to_thread(ctx.vault.seal,request,context(ctx.tenant,ctx.owner,dispatch_id,"bounty-request"))
    async with scoped(ctx.pool,ctx.tenant) as db:
        await ctx.fence(db)
        inserted = await db.fetchval('''INSERT INTO assurance_bounties
          (tenant_id,owner_id,id,approval_id,provider_id,policy_sha256,request_sha256,request_cipher,
           receipt_key,max_amount_minor,currency,approval_expires_at,state)
          SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'unknown'
          WHERE clock_timestamp()<$12::timestamptz ON CONFLICT DO NOTHING RETURNING id''',
          ctx.tenant,ctx.owner,dispatch_id,approval_id,policy.provider_id,policy.fingerprint(),request_hash,sealed,
          policy.receipt_signing_key,request["max_amount_minor"],request["currency"],expires_at)
        if inserted:
            await audit(db,ctx.tenant,ctx.owner,"bounty.dispatch.intent",dispatch_id,{"state":"unknown","automatic_retry":False})
            return dispatch_id,request_hash,True
        row = await db.fetchrow('''SELECT request_sha256,state FROM assurance_bounties
          WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 FOR SHARE''',ctx.tenant,ctx.owner,dispatch_id)
        if not row or row["request_sha256"] != request_hash:
            raise ValueError("Approval expired or a different dispatch already used this approval")
        return dispatch_id,request_hash,False


async def bounty_row(ctx, dispatch_id, db=None):
    query = "SELECT * FROM assurance_bounties WHERE tenant_id=$1 AND owner_id=$2 AND id=$3"
    if db is not None:
        row = await db.fetchrow(query+" FOR UPDATE",ctx.tenant,ctx.owner,UUID(str(dispatch_id)))
    else:
        async with scoped(ctx.pool,ctx.tenant) as connection:
            row = await connection.fetchrow(query,ctx.tenant,ctx.owner,UUID(str(dispatch_id)))
    if not row: raise RecordUnavailable("External task unavailable")
    return row


async def _receipt(ctx,db,effect,result):
    from .bounty import validate_receipt
    _, dispatch_id, envelope, record_id = effect
    row = await bounty_row(ctx,dispatch_id,db)
    now = await db.fetchval("SELECT clock_timestamp()")
    receipt = validate_receipt(envelope,row,now)
    receipt_hash = digest(canonical(envelope))
    if row["receipt_sha256"] == receipt_hash:
        return {**result,"dispatch_id":str(dispatch_id),"state":row["state"],"receipt_replayed":True}
    if row["state"] in {"completed","rejected"} or receipt.sequence <= row["receipt_sequence"]:
        raise ValueError("External task receipt is stale or its state is terminal")
    if row["provider_receipt_id"] and row["provider_receipt_id"] != receipt.provider_receipt_id:
        raise ValueError("Provider receipt identity changed")
    await db.execute('''UPDATE assurance_bounties SET state=$4,receipt_sequence=$5,receipt_sha256=$6,
      receipt_record_id=$7,provider_receipt_id=$8,updated_at=clock_timestamp()
      WHERE tenant_id=$1 AND owner_id=$2 AND id=$3''',ctx.tenant,ctx.owner,dispatch_id,receipt.status,
      receipt.sequence,receipt_hash,record_id,receipt.provider_receipt_id)
    await audit(db,ctx.tenant,ctx.owner,"bounty.receipt.validated",dispatch_id,{"state":receipt.status,"sequence":receipt.sequence})
    return {**result,"dispatch_id":str(dispatch_id),"state":receipt.status,"receipt_replayed":False}


async def commit(ctx,db,effect,result):
    if effect[0] == "assurance_dp_release": return await _dp(ctx,db,effect)
    if effect[0] == "assurance_bounty_receipt": return await _receipt(ctx,db,effect,result)
    raise ValueError("Unknown assurance state effect")
