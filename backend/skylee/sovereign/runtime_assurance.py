"""Owner-scoped execution assurance: lifecycle evidence and fenced failures.

Uses the existing transactional job/task ledger. No new execution or egress
authority. No prompt or result bytes are selected by the diagnostics endpoint.
"""
from collections import Counter

SAMPLE_LIMIT = 200
TERMINAL = frozenset(("complete", "failed", "cancelled"))


def classify(row):
    """Classify a committed task/job observation, never a repair command."""
    state, job = row["state"], row["job_status"]
    if state in TERMINAL:
        return "terminal"
    if state not in ("queued", "running"):
        return "unknown_state"
    if job is None:
        return "missing_job"
    if job == "dead":
        return "dead_job_pending_reconciliation"
    if job == "done":
        return "premature_job_acknowledgement"
    if job == "queued":
        return "awaiting_worker" if state == "queued" else "awaiting_reclaim"
    if job == "running":
        if row["expired"]:
            return ("exhausted_lease" if row["attempts"] >= row["max_attempts"]
                    else "expired_lease_recoverable")
        if state == "running" and row["generation_matches"]:
            return "active_lease"
        return "claim_pending_initialization"
    return "unknown_state"


def summarize(rows):
    rows = list(rows)
    truncated = len(rows) > SAMPLE_LIMIT
    rows = rows[:SAMPLE_LIMIT]
    counts = Counter(classify(row) for row in rows)
    anomalies = ("missing_job", "dead_job_pending_reconciliation",
                 "premature_job_acknowledgement", "exhausted_lease", "unknown_state")
    return {"version": "runtime-assurance-v1", "sample_size": len(rows),
            "sample_limit": SAMPLE_LIMIT, "sample_truncated": truncated,
            "task_states": dict(sorted(Counter(row["state"] for row in rows).items())),
            "lifecycle": dict(sorted(counts.items())),
            "operator_attention_count": sum(counts[key] for key in anomalies),
            "scope": "latest_owner_tasks_only", "read_only": True,
            "production_authority": False}


async def snapshot(db, principal):
    rows = await db.fetch("""
        SELECT t.state, j.status AS job_status, j.attempts, j.max_attempts,
               (j.lease_until IS NULL OR j.lease_until <= statement_timestamp()) AS expired,
               coalesce(t.generation = j.lease_token, false) AS generation_matches
        FROM sovereign_tasks t
        LEFT JOIN jobs j ON j.tenant_id=t.tenant_id AND j.owner_id=t.owner_id
            AND j.kind='sovereign' AND j.resource_id=t.id
        WHERE t.tenant_id=$1 AND t.owner_id=$2
        ORDER BY t.created_at DESC, t.id DESC LIMIT $3
    """, principal.tenant, principal.user, SAMPLE_LIMIT + 1)
    return summarize(rows)


async def record_failure(db, principal, job, operation, error, permanent, diagnostics=None):
    """Fence a failed attempt inside the caller's scoped transaction.

    Lock order is job then task, matching initialization. Consent
    revocation/cancellation and a superseding generation win over failure.
    """
    from ..db import audit
    tenant, owner, rid = principal.tenant, principal.user, job["resource_id"]
    generation = job["lease_token"]
    lease = await db.fetchrow("""
        SELECT attempts,max_attempts FROM jobs
        WHERE id=$1 AND tenant_id=$2 AND owner_id=$3 AND kind='sovereign'
          AND resource_id=$4 AND lease_token=$5 AND status='running'
          AND lease_until>clock_timestamp() FOR UPDATE
    """, job["id"], tenant, owner, rid, generation)
    if lease is None:
        return "lease_lost"
    retry = not permanent and lease["attempts"] < lease["max_attempts"]
    state = "queued" if retry else "failed"
    changed = await db.fetchval("""
        UPDATE sovereign_tasks SET state=$5,error_code=$6,
            finished_at=CASE WHEN $5='failed' THEN clock_timestamp() ELSE NULL END
        WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND generation=$4
          AND state='running' RETURNING id
    """, tenant, owner, rid, generation, state, type(error).__name__)
    if changed is None:
        return "superseded"
    await db.execute("""
        UPDATE sovereign_records SET state='revoked',envelope=NULL,revoked_at=now()
        WHERE tenant_id=$1 AND owner_id=$2 AND task_id=$3 AND generation=$4
          AND state='staged'
    """, tenant, owner, rid, generation)
    if diagnostics is not None:
        await db.execute("""
            UPDATE jobs SET diagnostic=diagnostic || $6::jsonb
            WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND resource_id=$4
              AND lease_token=$5 AND status='running'
        """, tenant, owner, job["id"], rid, generation, {"analysis": diagnostics})
    await audit(db, tenant, owner, "sovereign.task.failed", rid,
                {"operation": operation, "code": type(error).__name__,
                 "retryable": retry, "attempt": lease["attempts"]})
    return "retry" if retry else ("failed" if permanent else "exhausted")
