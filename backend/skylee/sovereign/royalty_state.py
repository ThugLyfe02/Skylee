"""Royalty settlement is one locked transaction with task publication."""
from __future__ import annotations

from ..db import audit
from .frontier_common import sha


async def commit(ctx, db, effect, result):
    from .royalties import enrolled
    _, policy, request, outcome, journal, record, allocations = effect
    if sha(enrolled(ctx, policy.id).model_dump(mode="json")) != sha(policy.model_dump(mode="json")):
        raise PermissionError("Royalty enrollment changed before settlement")
    binding = sha(policy.model_dump(mode="json"))
    await db.execute("""INSERT INTO horizon_credit_pools(tenant_id,owner_id,id,policy_sha256,budget_credits,expires_at)
        VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(tenant_id,owner_id,id) DO NOTHING""",
        ctx.tenant, ctx.owner, policy.id, binding, policy.budget_credits, policy.expires_at)
    pool = await db.fetchrow("SELECT * FROM horizon_credit_pools WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 FOR UPDATE", ctx.tenant, ctx.owner, policy.id)
    if pool["policy_sha256"] != binding:
        raise ValueError("A changed pool policy requires a fresh pool identifier")
    previous = await db.fetchrow("SELECT id,record_id FROM horizon_credit_settlements WHERE tenant_id=$1 AND owner_id=$2 AND outcome_id=$3", ctx.tenant, ctx.owner, outcome)
    if previous:
        raise ValueError("This outcome already has a committed credit award")
    entries = []
    for contribution, pseudonym, amount in sorted(allocations, key=lambda row: str(row[0])):
        row = await db.fetchrow("""SELECT s.owner_id,s.expires_at FROM sovereign_contributions s
            JOIN sovereign_consents c ON (c.tenant_id,c.owner_id,c.scope)=(s.tenant_id,s.owner_id,s.scope)
            JOIN sovereign_records r ON (r.tenant_id,r.id)=(s.tenant_id,s.record_id)
            WHERE s.tenant_id=$1 AND s.id=$2 AND s.scope='shared_patterns' AND s.withdrawn_at IS NULL
              AND s.expires_at>clock_timestamp() AND c.enabled AND c.revision=s.consent_revision
              AND r.state='active' FOR SHARE OF s,c,r""", ctx.tenant, contribution)
        if row is None or ctx.contributor_id(row["owner_id"]) != pseudonym:
            raise PermissionError("Contributor authorization changed before credit settlement")
        ctx.require_valid_until(row["expires_at"])
        if amount:
            entries.append((contribution, row["owner_id"], amount))
    if sum(row[2] for row in entries) != request.credits:
        raise ArithmeticError("Credit journal must conserve the approved award")
    updated = await db.fetchval("""UPDATE horizon_credit_pools SET spent_credits=spent_credits+$4
        WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND spent_credits+$4<=budget_credits
          AND expires_at>clock_timestamp() RETURNING spent_credits""", ctx.tenant, ctx.owner, policy.id, request.credits)
    if updated is None:
        raise ValueError("Royalty budget exhausted or expired")
    await db.execute("""INSERT INTO horizon_credit_settlements(tenant_id,owner_id,id,pool_id,outcome_id,attribution_id,record_id,credits)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8)""", ctx.tenant, ctx.owner, journal, policy.id, outcome, request.attribution_id, record, request.credits)
    for contribution, beneficiary, amount in entries:
        await db.execute("""INSERT INTO horizon_credit_entries(tenant_id,payer_id,journal_id,contribution_id,beneficiary_id,credits)
            VALUES($1,$2,$3,$4,$5,$6)""", ctx.tenant, ctx.owner, journal, contribution, beneficiary, amount)
    await audit(db, ctx.tenant, ctx.owner, "royalty.settled", journal, {"credits": request.credits, "beneficiaries": len(entries)})
    return {**result, "status": "settled", "pool_spent_credits": updated}
