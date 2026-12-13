"""Explicitly approved bounded webhook tasks; uncertain POST outcomes never retry."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
import re
import socket
import threading
import time
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid5, NAMESPACE_URL

from pydantic import Field, StrictBool, StrictInt, model_validator

from ..crypto import canonical
from ..db import scoped
from .assurance_state import bounty_row, read_private, reserve_dispatch, selected_file
from .connectors import safe_path_template, strict_json
from .documents import Request
from .frontier_common import sha
from .research import normalize_url, verified_addresses, PinnedHTTPSConnection
from .threshold_vault import un64, verify_message

_POOL=ThreadPoolExecutor(max_workers=2,thread_name_prefix="skylee-bounty")
_SLOTS=threading.BoundedSemaphore(2)
_CREDENTIAL=re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer\s+[A-Za-z0-9._~+/-]{12,}|\b(?:password|api[_-]?key|access[_-]?token|secret)\s*[:=]\s*\S+",re.I)


class BountyPolicy(Request):
    provider_id: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
    tenant_id: UUID
    owner_id: UUID
    origin: str = Field(max_length=300)
    path: str = Field(max_length=300)
    approval_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    expires: datetime
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    max_amount_minor: StrictInt = Field(ge=1,le=100000000)
    idempotency_supported: StrictBool
    idempotency_header: Literal["Idempotency-Key"] = "Idempotency-Key"
    receipt_signing_key: str = Field(min_length=44,max_length=44)
    secret_ref: str | None = Field(default=None,pattern=r"^SKYLEE_BOUNTY_SECRET_[A-Z0-9_]{1,64}$")
    timeout_seconds: StrictInt = Field(default=15,ge=1,le=30)

    @model_validator(mode="after")
    def bound(self):
        parsed=urlsplit(normalize_url(self.origin))
        if self.origin!="https://"+parsed.hostname or parsed.path!="/" or parsed.query:
            raise ValueError("Bounty origin must be one exact public HTTPS authority")
        safe_path_template(self.path)
        if "{" in self.path or self.expires.tzinfo is None or not self.idempotency_supported:
            raise ValueError("Provider needs a fixed path, aware expiry and explicit idempotency attestation")
        un64(self.receipt_signing_key,size=32)
        return self

    def fingerprint(self):return sha(self.model_dump(mode="json"))


def policies(settings):
    values=getattr(settings,"bounty_policies",None)
    if values is None:values=os.getenv("SKYLEE_BOUNTIES_JSON","[]")
    if isinstance(values,str):values=strict_json(values.encode(),256*1024)
    if not isinstance(values,list) or len(values)>64:raise ValueError("Bounty registry exceeds its bound")
    result=[x if isinstance(x,BountyPolicy) else BountyPolicy.model_validate(x) for x in values]
    if len({x.provider_id for x in result})!=len(result):raise ValueError("Duplicate bounty provider identity")
    return result


def enrolled(ctx,provider_id):
    found=[x for x in policies(ctx.settings) if x.provider_id==provider_id]
    if len(found)!=1 or (found[0].tenant_id,found[0].owner_id)!=(ctx.tenant,ctx.owner):
        raise PermissionError("External task provider is not enrolled for this owner")
    ctx.require_valid_until(found[0].expires)
    return found[0]


class Prepare(Request):
    source_ids: list[UUID] = Field(min_length=1,max_length=16)
    title: str = Field(min_length=3,max_length=160)
    sanitized_task: str = Field(min_length=10,max_length=6000)
    acceptance_criteria: list[str] = Field(min_length=1,max_length=12)
    max_amount_minor: StrictInt = Field(ge=1,le=100000000)
    currency: str = Field(pattern=r"^[A-Z]{3}$")

    @model_validator(mode="after")
    def safe_fields(self):
        if len(set(self.source_ids))!=len(self.source_ids):raise ValueError("Duplicate source lineage")
        if any(not x.strip() or len(x)>500 for x in self.acceptance_criteria):raise ValueError("Acceptance criteria exceed their bound")
        if _CREDENTIAL.search("\n".join([self.title,self.sanitized_task,*self.acceptance_criteria])):
            raise ValueError("Remove apparent credential material before preparing a public task")
        return self


class Approve(Request):
    task_id: UUID
    task_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    provider_id: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
    owner_approved_dispatch_and_budget: StrictBool
    public_release_reviewed: StrictBool
    review: str = Field(min_length=10,max_length=2000)
    expires_at: datetime

    @model_validator(mode="after")
    def explicit(self):
        if not self.owner_approved_dispatch_and_budget or not self.public_release_reviewed or self.expires_at.tzinfo is None:
            raise ValueError("Dispatch requires explicit review of exact disclosure, provider and spend")
        if not datetime.now(timezone.utc)<self.expires_at<=datetime.now(timezone.utc)+timedelta(days=7):
            raise ValueError("Dispatch approval must expire within seven days")
        return self


class Dispatch(Request):
    approval_id: UUID


class Receipt(Request):
    dispatch_id: UUID
    receipt_file_id: UUID


class Status(Request):
    dispatch_id: UUID


class ProviderReceipt(Request):
    protocol: Literal["skylee.bounty.receipt.v1"]
    dispatch_id: UUID
    request_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    provider_receipt_id: str = Field(pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    sequence: StrictInt = Field(ge=1,le=1000000)
    status: Literal["accepted","completed","rejected"]
    amount_minor: StrictInt = Field(ge=0,le=100000000)
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    issued_at: StrictInt = Field(ge=1)
    result_text: str = Field(default="",max_length=4000)


OPERATIONS={"bounty.prepare":Prepare,"bounty.approve":Approve,"bounty.dispatch":Dispatch,
            "bounty.receipt":Receipt,"bounty.status":Status}
CONSENTS={name:"artifact_execution" for name in OPERATIONS if name!="bounty.status"}


def outgoing(task,dispatch_id):
    public={key:task[key] for key in ("title","sanitized_task","acceptance_criteria","max_amount_minor","currency")}
    return {"protocol":"skylee.bounty.request.v1","dispatch_id":str(dispatch_id),**public}


def validate_receipt(envelope,row,now=None):
    now=now or datetime.now(timezone.utc)
    body=verify_message(envelope,row["receipt_key"],"skylee.bounty.receipt.v1",maximum=65536)
    receipt=ProviderReceipt.model_validate(body)
    if (receipt.dispatch_id!=row["id"] or receipt.request_sha256!=row["request_sha256"]
            or receipt.currency!=row["currency"] or receipt.amount_minor>row["max_amount_minor"]
            or receipt.status=="rejected" and receipt.amount_minor!=0):
        raise ValueError("Receipt differs from the approved request, currency or budget")
    if not int(row["created_at"].timestamp())-60<=receipt.issued_at<=int(now.timestamp())+60:
        raise ValueError("Provider receipt timestamp is outside its dispatch window")
    return receipt


def _post(policy,body,cancelled,holder):
    deadline=min(time.monotonic()+policy.timeout_seconds,time.monotonic()+max(0,policy.expires.timestamp()-time.time()))
    connection,secret=None,""
    def remaining():
        seconds=deadline-time.monotonic()
        if cancelled.is_set() or seconds<=0:raise TimeoutError("External task deadline exceeded")
        return seconds
    try:
        remaining()
        host=urlsplit(policy.origin).hostname
        addresses=verified_addresses(socket.getaddrinfo(host,443,type=socket.SOCK_STREAM))
        remaining()
        headers={"Content-Type":"application/json","Accept":"application/json","Accept-Encoding":"identity",
                 "Idempotency-Key":body["request"]["dispatch_id"],"Connection":"close"}
        if policy.secret_ref:
            secret=os.getenv(policy.secret_ref,"")
            if not 16<=len(secret)<=4096 or any(ord(x)<33 or ord(x)>126 for x in secret):
                raise ValueError("Enrolled task credential is unavailable")
            headers["Authorization"]="Bearer "+secret
        raw=canonical(body)
        if len(raw)>32768:raise ValueError("External request exceeds its bound")
        family,address=addresses[0]
        connection=PinnedHTTPSConnection(host,family,address,remaining())
        holder["connection"]=connection
        # Finish TCP/TLS before the final authorization-time check: the
        # inherited request() would otherwise send immediately after a slow
        # handshake using the socket's earlier timeout.
        connection.connect()
        timeout=remaining()
        if connection.sock:connection.sock.settimeout(timeout)
        connection.request("POST",policy.path,body=raw,headers=headers)
        timeout=remaining()
        if connection.sock:connection.sock.settimeout(timeout)
        response=connection.getresponse()
        if response.status!=200:raise ValueError("External task did not return an authenticated outcome")
        fields=response.getheaders()
        if len(fields)>32 or sum(len(k)+len(v) for k,v in fields)>16384:raise ValueError("Response headers exceed their bound")
        if response.getheader("Content-Encoding","identity").lower() not in {"identity",""}:
            raise ValueError("Compressed external responses are disabled")
        if response.getheader("Content-Type","").split(";",1)[0].strip().lower()!="application/json":
            raise ValueError("Unexpected external receipt format")
        lengths=[v for k,v in fields if k.lower()=="content-length"]
        if len(lengths)>1 or lengths and (not lengths[0].isdigit() or int(lengths[0])>65536):
            raise ValueError("External receipt size is invalid")
        result=bytearray()
        while True:
            timeout=remaining()
            if connection.sock:connection.sock.settimeout(timeout)
            chunk=response.read1(min(16384,65537-len(result)))
            if not chunk:break
            result.extend(chunk)
            if len(result)>65536:raise ValueError("External receipt exceeds its bound")
        remaining()
        if lengths and len(result)!=int(lengths[0]):raise ValueError("Truncated external receipt")
        value=strict_json(bytes(result),65536)
        if secret:
            pending=[value]
            while pending:
                item=pending.pop()
                if isinstance(item,str) and secret in item:raise ValueError("External receipt reflected a credential")
                if isinstance(item,dict):pending.extend(item.keys());pending.extend(item.values())
                elif isinstance(item,list):pending.extend(item)
        return value
    except Exception:
        raise ValueError("External task outcome is unknown; automatic retry is prohibited") from None
    finally:
        if connection:connection.close()


async def send_once(policy,body):
    if not _SLOTS.acquire(blocking=False):raise ValueError("External task transport is at capacity")
    cancelled,holder=threading.Event(),{}
    try:
        future=asyncio.get_running_loop().run_in_executor(_POOL,_post,policy,body,cancelled,holder)
    except BaseException:
        _SLOTS.release();raise
    def finished(task):
        _SLOTS.release()
        if not task.cancelled():task.exception()
    future.add_done_callback(finished)
    try:
        timeout=min(policy.timeout_seconds,max(0,policy.expires.timestamp()-time.time()))
        return await asyncio.wait_for(asyncio.shield(future),timeout)
    finally:
        cancelled.set()
        if holder.get("connection"):holder["connection"].abort()


async def _stage_receipt(ctx,row,envelope,parents):
    receipt=validate_receipt(envelope,row)
    result={"dispatch_id":str(row["id"]),"receipt":receipt.model_dump(mode="json"),
            "provider_signature_verified":True,"request_and_budget_bound":True,
            "work_quality_or_truth_verified":False,"external_result_is_untrusted":True}
    rid=await ctx.store.create("bounty.receipt",result,parents=parents)
    ctx.pending_effects.append(("assurance_bounty_receipt",row["id"],envelope,rid))
    return {"record_id":str(rid),"state":"pending_receipt_commit",**result}


async def perform(ctx,operation,payload):
    request=OPERATIONS[operation].model_validate(payload)
    if isinstance(request,Status):
        row=await bounty_row(ctx,request.dispatch_id)
        return {"dispatch_id":str(row["id"]),"state":row["state"],"max_amount_minor":row["max_amount_minor"],
                "currency":row["currency"],"provider_id":row["provider_id"],"receipt_sequence":row["receipt_sequence"],
                "automatic_retry":False,"unknown_means_possibly_sent":row["state"]=="unknown"}
    revision=await ctx.require_consent("artifact_execution")
    if isinstance(request,Prepare):
        for identifier in request.source_ids:await ctx.store.describe(identifier)
        result={**request.model_dump(mode="json"),"version":"reviewable-external-task-v5",
                "sanitization_is_owner_responsibility":True,"external_dispatch_performed":False}
        rid=await ctx.store.create("bounty.task",result,parents=request.source_ids)
        return {"record_id":str(rid),"payload_sha256":sha(result),**result}
    if isinstance(request,Approve):
        task=(await read_private(ctx,request.task_id,"bounty.task"))["payload"]
        if sha(task)!=request.task_sha256:raise ValueError("Approval must bind the exact prepared public task")
        policy=enrolled(ctx,request.provider_id)
        if task["currency"]!=policy.currency or task["max_amount_minor"]>policy.max_amount_minor:
            raise ValueError("Task currency or maximum spend exceeds provider enrollment")
        if request.expires_at>policy.expires:raise ValueError("Owner approval cannot outlive provider enrollment")
        ctx.require_valid_until(request.expires_at)
        result={**request.model_dump(mode="json"),"policy_sha256":policy.fingerprint(),"consent_revision":revision,
                "external_dispatch_performed":False}
        rid=await ctx.store.create("bounty.approval",result,parents=[request.task_id])
        return {"record_id":str(rid),"payload_sha256":sha(result),**result}
    if isinstance(request,Receipt):
        row=await bounty_row(ctx,request.dispatch_id)
        approval=(await read_private(ctx,row["approval_id"],"bounty.approval"))["payload"]
        if approval["consent_revision"]!=revision:raise PermissionError("Original dispatch consent changed")
        raw,meta=await selected_file(ctx,request.receipt_file_id,{"application/json","text/plain"},65536)
        return await _stage_receipt(ctx,row,strict_json(raw,65536),[row["approval_id"],request.receipt_file_id])
    approval=(await read_private(ctx,request.approval_id,"bounty.approval"))["payload"]
    if approval["consent_revision"]!=revision:raise PermissionError("Original dispatch consent changed")
    policy=enrolled(ctx,approval["provider_id"])
    expiry=datetime.fromisoformat(approval["expires_at"])
    ctx.require_valid_until(expiry)
    if policy.fingerprint()!=approval["policy_sha256"]:raise PermissionError("Provider enrollment changed since exact owner approval")
    task=(await read_private(ctx,approval["task_id"],"bounty.task"))["payload"]
    if sha(task)!=approval["task_sha256"] or approval["owner_approved_dispatch_and_budget"] is not True or approval["public_release_reviewed"] is not True:
        raise ValueError("Dispatch lacks exact live disclosure and budget approval")
    dispatch_id=uuid5(NAMESPACE_URL,"skylee-bounty-v5:"+str(ctx.tenant)+":"+str(ctx.owner)+":"+str(request.approval_id))
    public=outgoing(task,dispatch_id)
    dispatch_id,request_hash,fresh=await reserve_dispatch(ctx,request.approval_id,policy,public,expiry)
    if not fresh:
        row=await bounty_row(ctx,dispatch_id)
        return {"dispatch_id":str(dispatch_id),"state":row["state"],"automatic_retry":False,"new_network_attempt":False}
    # Reservation already committed. Every exception/cancellation leaves the
    # durable unknown state; a queued retry of this approval never sends again.
    try:
        # Hold the current source/consent rows across this bounded irreversible
        # attempt. The independently committed intent survives a later rollback.
        async with scoped(ctx.pool,ctx.tenant) as db:
            await ctx.fence(db)
            envelope=await send_once(policy.model_copy(update={"expires":min(policy.expires,expiry)}),
                                     {"request":public,"request_sha256":request_hash})
        if enrolled(ctx,policy.provider_id).fingerprint()!=policy.fingerprint():
            raise PermissionError("Provider enrollment changed during the external attempt")
        ctx.require_valid_until(expiry)
        await ctx.require_consent("artifact_execution")
        row=await bounty_row(ctx,dispatch_id)
        return await _stage_receipt(ctx,row,envelope,[request.approval_id])
    except asyncio.CancelledError:raise
    except Exception:
        return {"dispatch_id":str(dispatch_id),"state":"unknown","automatic_retry":False,
                "new_network_attempt":True,"owner_action":"Import an authenticated provider receipt to reconcile; do not assume the request was not sent."}
