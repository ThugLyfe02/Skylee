"""Publication-transaction state changes for replay protection and timed vaults."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import re
from uuid import UUID, uuid4

from ..crypto import canonical, context, digest, un64
from ..db import scoped, audit
from .common import ConsentRequired
from .provenance import ReceiptSigner
from .store import RecordUnavailable


async def claim(ctx, namespace, nonce, commitment, record_id):
    if not re.fullmatch(r"[a-z][a-z0-9_.:-]{0,199}", namespace) or not re.fullmatch(r"[0-9a-f]{64}", commitment):
        raise ValueError("Invalid cryptographic replay claim")
    await ctx.store.describe(record_id)
    ctx.pending_effects.append(("crypto_claim", namespace, UUID(str(nonce)), commitment, UUID(str(record_id))))


def valid_policy(policy, now):
    keys = {"not_before", "expires_at", "heartbeat_seconds", "recovery_public_key", "release_authority_key"}
    if set(policy) != keys or any(type(policy[x]) is not int for x in ("not_before", "expires_at", "heartbeat_seconds")):
        raise ValueError("Invalid threshold policy contract")
    if not now < policy["not_before"] < policy["expires_at"] <= min(4102444800, now+365*86400):
        raise ValueError("Threshold release window must be future and within one year")
    if not 60 <= policy["heartbeat_seconds"] <= 2592000:
        raise ValueError("Invalid heartbeat interval")
    for name in ("recovery_public_key", "release_authority_key"):
        if not isinstance(policy[name], str) or len(policy[name]) not in (43, 44) or len(un64(policy[name])) != 32:
            raise ValueError("Invalid threshold public key")


async def register(ctx, vault_id, record_id, package_hash, policy):
    await ctx.require_consent("memory")
    await ctx.store.describe(record_id)
    if not re.fullmatch(r"[0-9a-f]{64}", package_hash):
        raise ValueError("Invalid threshold package digest")
    if policy.get("release_authority_key") != ReceiptSigner(ctx.settings).public:
        raise ValueError("Package must pin the enrolled gateway release authority")
    ctx.pending_effects.append(("threshold_register", UUID(str(vault_id)), UUID(str(record_id)), package_hash, dict(policy)))
    return {"vault_id": str(vault_id), "state": "pending_commit", "revision": 1}


async def transition(ctx, vault_id, expected_revision, action, parameters):
    if action not in {"heartbeat", "release", "cancel"} or parameters or type(expected_revision) is not int or expected_revision < 1:
        raise ValueError("Invalid threshold transition")
    vault_id = UUID(str(vault_id))
    async with scoped(ctx.pool, ctx.tenant) as db:
        row = await db.fetchrow("SELECT record_id,consent_revision FROM threshold_vaults WHERE tenant_id=$1 AND owner_id=$2 AND id=$3", ctx.tenant, ctx.owner, vault_id)
    if not row:
        raise RecordUnavailable("Threshold vault unavailable")
    if action != "cancel":
        revision = await ctx.require_consent("memory")
        if revision != row["consent_revision"]:
            raise ConsentRequired("Threshold registration consent has changed")
        await ctx.store.describe(row["record_id"])
    ctx.pending_effects.append(("threshold_transition", vault_id, expected_revision, action))
    return {"vault_id": str(vault_id), "state": "pending_commit", "revision": expected_revision}


def next_state(row, expected_revision, action, now):
    if row["revision"] != expected_revision:
        raise ValueError("Threshold policy revision conflict")
    if row["state"] != "armed":
        raise ValueError("Threshold policy is terminal")
    if now >= row["expires_at"]:
        return "expired", row["not_before"]
    if action == "cancel":
        return "cancelled", row["not_before"]
    if action == "heartbeat":
        if now >= row["not_before"]:
            raise ValueError("Release window is already open")
        # Preserve a nonempty release interval even at the policy's last second.
        return "armed", max(row["not_before"], min(now+row["heartbeat_seconds"], row["expires_at"]-1))
    if now < row["not_before"]:
        raise ValueError("Threshold release window has not opened")
    return "released", row["not_before"]


async def schedule_release(ctx, db, vault_id, revision, due_at, record_id):
    # Retire the prior delayed outbox when a heartbeat supersedes it. A running
    # release still faces the row lock and exact revision comparison at commit.
    retired = await db.fetch("""UPDATE sovereign_tasks SET state='cancelled',error_code='threshold_revision_superseded'
      WHERE tenant_id=$1 AND owner_id=$2 AND operation='threshold.release' AND state='queued'
      AND source_ids=ARRAY[$3]::uuid[] RETURNING id""", ctx.tenant, ctx.owner, record_id)
    if retired:
        await db.execute("UPDATE jobs SET status='done',error_code='threshold_revision_superseded' WHERE tenant_id=$1 AND owner_id=$2 AND resource_id=ANY($3::uuid[]) AND kind='sovereign' AND status='queued'", ctx.tenant, ctx.owner, [row['id'] for row in retired])
    task_id = uuid4()
    payload = {"vault_id": str(vault_id), "expected_revision": revision}
    sealed = await asyncio.to_thread(ctx.vault.seal, payload, context(ctx.tenant, ctx.owner, task_id, "task-input"))
    await db.execute('''INSERT INTO sovereign_tasks(tenant_id,id,owner_id,operation,payload_cipher,request_hash,idempotency_key,consent_snapshot,source_ids)
      VALUES($1,$2,$3,'threshold.release',$4,$5,$6,$7,$8)''', ctx.tenant, task_id, ctx.owner, sealed,
                     digest(canonical(["threshold.release", payload])), uuid4(), ctx.consent_snapshot, [record_id])
    await db.execute("INSERT INTO jobs(tenant_id,owner_id,kind,resource_id,available_at) VALUES($1,$2,'sovereign',$3,$4)",
                     ctx.tenant, ctx.owner, task_id, datetime.fromtimestamp(due_at, timezone.utc))
    return str(task_id)


async def commit(ctx, db, effect, result):
    if effect[0] == "crypto_claim":
        _, namespace, nonce, commitment, record_id = effect
        # A unique violation aborts the complete transaction. It is never an
        # upsert: a different task cannot replace a prior protocol statement.
        claimed = await db.fetchval('''INSERT INTO sovereign_crypto_claims(tenant_id,owner_id,namespace,nonce,digest,record_id)
          VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING RETURNING nonce''',
            ctx.tenant, ctx.owner, namespace, nonce, commitment, record_id)
        if claimed is None:
            raise ValueError("Cryptographic protocol statement has already been consumed")
        return result
    if effect[0] == "threshold_register":
        now = int(await db.fetchval("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint"))
        _, vault_id, record_id, package_hash, policy = effect
        valid_policy(policy, now)
        inserted=await db.fetchval('''INSERT INTO threshold_vaults(tenant_id,owner_id,id,record_id,package_sha256,consent_revision,
          not_before,expires_at,heartbeat_seconds,recovery_public_key,release_authority_key)
          SELECT $1,$2,$3,$4,$5,$6,$7::bigint,$8::bigint,$9,$10,$11
          WHERE to_timestamp($7::bigint)>clock_timestamp() AND to_timestamp($8::bigint)>clock_timestamp() RETURNING id''', ctx.tenant, ctx.owner, vault_id, record_id, package_hash,
            ctx.consent_snapshot["memory"], policy["not_before"], policy["expires_at"], policy["heartbeat_seconds"],
            policy["recovery_public_key"], policy["release_authority_key"])
        if inserted!=vault_id:raise ValueError('Threshold registration window has elapsed')
        task_id = await schedule_release(ctx, db, vault_id, 1, policy["not_before"], record_id)
        await audit(db, ctx.tenant, ctx.owner, "threshold.registered", vault_id, {"revision": 1})
        return {**result, "vault_id": str(vault_id), "state": "armed", "revision": 1,
                "not_before": policy["not_before"], "expires_at": policy["expires_at"], "release_task_id": task_id}
    _, vault_id, expected_revision, action = effect
    row = await db.fetchrow("SELECT * FROM threshold_vaults WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 FOR UPDATE", ctx.tenant, ctx.owner, vault_id)
    if not row:
        raise RecordUnavailable("Threshold vault unavailable")
    # The lock may have waited behind a transaction that eventually rolled back.
    # Its wait must never preserve an outdated heartbeat/release deadline.
    now = int(await db.fetchval("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint"))
    if action != "cancel" and ctx.consent_snapshot.get("memory") != row["consent_revision"]:
        raise ConsentRequired("Threshold registration consent has changed")
    state, not_before = next_state(row, expected_revision, action, now)
    if state in ('released','armed'):
        deadline=row['expires_at'] if state=='released' else row['not_before']
        ctx.require_valid_until(datetime.fromtimestamp(deadline,timezone.utc))
    revision, certificate, release_cipher = expected_revision+1, None, None
    if state == "released":
        from .threshold_vault import sign_release_certificate
        signer = ReceiptSigner(ctx.settings)
        if signer.public != row["release_authority_key"]:
            raise ValueError("Release authority key changed")
        body = {"protocol": "skylee.threshold.release.v1", "vault_id": str(vault_id),
                "tenant_id": str(ctx.tenant), "owner_id": str(ctx.owner), "package_sha256": row["package_sha256"],
                "revision": revision, "action": "release", "issued_at": now, "not_before": row["not_before"],
                "expires_at": min(row["expires_at"], now+300), "recovery_public_key": row["recovery_public_key"], "nonce": str(uuid4())}
        certificate = sign_release_certificate(body, signer.key)
        release_cipher = await asyncio.to_thread(ctx.vault.seal, certificate, context(ctx.tenant, ctx.owner, vault_id, "threshold-release"))
    updated = await db.fetchval('''UPDATE threshold_vaults SET state=$4,revision=$5,not_before=$6,release_cipher=$7
      WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND revision=$8 AND
      CASE WHEN $4='expired' THEN clock_timestamp()>=to_timestamp(expires_at)
           WHEN $4='cancelled' THEN true
           WHEN $4='armed' THEN clock_timestamp()<to_timestamp(threshold_vaults.not_before) AND clock_timestamp()<to_timestamp(expires_at)
           WHEN $4='released' THEN clock_timestamp()>=to_timestamp(threshold_vaults.not_before) AND clock_timestamp()<to_timestamp(expires_at)
           ELSE false END RETURNING revision''',
      ctx.tenant, ctx.owner, vault_id, state, revision, not_before, release_cipher, expected_revision)
    if updated != revision:
        raise ValueError("Threshold policy revision conflict")
    result = {**result, "vault_id": str(vault_id), "state": state, "revision": revision,
              "not_before": not_before, "expires_at": row["expires_at"], "key_erasure_proven": False}
    if state == "armed":
        result["release_task_id"] = await schedule_release(ctx, db, vault_id, revision, not_before, row["record_id"])
    if certificate:
        result["release_certificate"] = certificate
    await audit(db, ctx.tenant, ctx.owner, "threshold."+state, vault_id, {"revision": revision, "action": action})
    return result


async def inspect(ctx, vault_id):
    """Owner-authenticated release receipt retrieval; never retrieves a key/share."""
    vault_id = UUID(str(vault_id))
    async with scoped(ctx.pool, ctx.tenant) as db:
        row = await db.fetchrow("SELECT * FROM threshold_vaults WHERE tenant_id=$1 AND owner_id=$2 AND id=$3", ctx.tenant, ctx.owner, vault_id)
    if not row:
        raise RecordUnavailable("Threshold vault unavailable")
    result = {"vault_id": str(vault_id), "state": row["state"], "revision": row["revision"],
              "not_before": row["not_before"], "expires_at": row["expires_at"],
              "release_certificate": None, "key_erasure_proven": False}
    if row["state"] != "released":
        return result
    revision = await ctx.require_consent("memory")
    if revision != row["consent_revision"]:
        raise ConsentRequired("Original threshold consent is no longer current")
    await ctx.store.describe(row["record_id"])
    async with scoped(ctx.pool, ctx.tenant) as db:
        await ctx.fence(db)
        locked = await db.fetchrow("SELECT * FROM threshold_vaults WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 FOR SHARE", ctx.tenant, ctx.owner, vault_id)
        now = int(await db.fetchval("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint"))
        if locked["state"] != "released" or locked["revision"] != row["revision"] or now >= row["expires_at"]:
            raise ValueError("Release receipt is outside its policy window")
        from .threshold_vault import sign_release_certificate
        signer = ReceiptSigner(ctx.settings)
        if signer.public != row["release_authority_key"]:
            raise ValueError("Release authority key changed")
        body = {"protocol": "skylee.threshold.release.v1", "vault_id": str(vault_id), "tenant_id": str(ctx.tenant),
                "owner_id": str(ctx.owner), "package_sha256": row["package_sha256"], "revision": row["revision"],
                "action": "release", "issued_at": now, "not_before": row["not_before"],
                "expires_at": min(row["expires_at"], now+300), "recovery_public_key": row["recovery_public_key"], "nonce": str(uuid4())}
        result["release_certificate"] = sign_release_certificate(body, signer.key)
        await audit(db, ctx.tenant, ctx.owner, "threshold.release_certificate.read", vault_id, {"revision": row["revision"]})
    return result
