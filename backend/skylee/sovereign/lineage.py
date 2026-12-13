"""Bounded live authorization for private and explicitly published ancestry.

All traversal happens on the caller's tenant-scoped database connection. A
private edge never changes owner. Only a live publication can introduce its
actual source owner, and that source's own ancestry is validated recursively.
"""
from __future__ import annotations

from uuid import UUID

MAX_VISITED = 1024
SHARED_SCOPES = frozenset({"shared_patterns", "matching"})


def _uuid(value) -> UUID:
    return value if isinstance(value, UUID) else UUID(str(value))


async def source_live(ctx, db, rid, owner=None, lock: bool = False) -> bool:
    """Validate a source and all authorization dependencies without decryption.

    `db` must be inside the surrounding transaction. With `lock=True`, live
    source, consent, publication and interaction-file rows are held FOR SHARE
    until that transaction's publication/read barrier completes. No aggregate
    query is locked. Missing, wrong-owner, expired, malformed and cyclic inputs
    all return False; database failures propagate and therefore fail closed.
    """
    try:
        tenant = _uuid(ctx.tenant)
        principal_owner = _uuid(ctx.owner)
        first_owner = _uuid(owner) if owner is not None else principal_owner
        first_id = _uuid(rid)
    except (ValueError, TypeError, AttributeError):
        return False
    suffix = " FOR SHARE" if lock else ""
    active: set[tuple] = set()
    finished: set[tuple] = set()
    visited: set[tuple] = set()
    checked_consents: set[tuple] = set()
    # Each item is (kind, source owner or None, identifier, leaving).
    pending = [("source", first_owner, first_id, False)]

    def reserve(key: tuple) -> bool:
        visited.add(key)
        return len(visited) <= MAX_VISITED

    async def consent_live(source_owner: UUID, scope: str) -> bool:
        if not isinstance(scope, str) or not scope:
            return False
        key = ("consent", source_owner, scope)
        if key in checked_consents:
            return True
        if not reserve(key):
            return False
        row = await db.fetchrow(
            "SELECT enabled,revision FROM sovereign_consents "
            "WHERE tenant_id=$1 AND owner_id=$2 AND scope=$3" + suffix,
            tenant, source_owner, scope)
        if row is None or not row["enabled"]:
            return False
        checked_consents.add(key)
        return True

    while pending:
        kind, source_owner, identifier, leaving = pending.pop()
        key = (kind, source_owner, identifier)
        if leaving:
            active.discard(key)
            finished.add(key)
            continue
        if key in active:
            return False
        if key in finished:
            continue
        if not reserve(key):
            return False
        active.add(key)
        pending.append((kind, source_owner, identifier, True))

        if kind == "publication":
            publication = await db.fetchrow(
                """SELECT s.id,s.owner_id,s.scope,s.record_id,s.consent_revision,
                          s.withdrawn_at,(s.expires_at>now()) AS unexpired,
                          c.enabled,c.revision,r.state AS record_state
                   FROM sovereign_contributions s
                   JOIN sovereign_consents c
                     ON (c.tenant_id,c.owner_id,c.scope)=(s.tenant_id,s.owner_id,s.scope)
                   JOIN sovereign_records r
                     ON (r.tenant_id,r.id,r.owner_id)=(s.tenant_id,s.record_id,s.owner_id)
                   WHERE s.tenant_id=$1 AND s.id=$2"""
                + (" FOR SHARE OF s,c,r" if lock else ""), tenant, identifier)
            if publication is None:
                return False
            if (publication["scope"] not in SHARED_SCOPES or publication["withdrawn_at"] is not None
                    or not publication["unexpired"] or not publication["enabled"]
                    or publication["revision"] != publication["consent_revision"]
                    or publication["record_state"] != "active"):
                return False
            try:
                actual_owner = _uuid(publication["owner_id"])
                record_id = _uuid(publication["record_id"])
            except (ValueError, TypeError):
                return False
            pending.append(("source", actual_owner, record_id, False))
            continue

        row = await db.fetchrow(
            """SELECT id,owner_id,state,task_id,generation,parents,shared_parents,
                      consent_scopes,(envelope IS NOT NULL) AS has_envelope
               FROM sovereign_records WHERE tenant_id=$1 AND owner_id=$2 AND id=$3""" + suffix,
            tenant, source_owner, identifier)
        if row is not None:
            staged = (row["state"] == "staged" and source_owner == principal_owner
                      and getattr(ctx, "task_id", None) is not None
                      and getattr(ctx, "generation", None) is not None
                      and row["task_id"] == ctx.task_id and row["generation"] == ctx.generation)
            if not row["has_envelope"] or row["state"] != "active" and not staged:
                return False
            for scope in row["consent_scopes"] or []:
                if not await consent_live(source_owner, scope):
                    return False
            try:
                parents = list(dict.fromkeys(_uuid(x) for x in (row["parents"] or [])))
                shared = list(dict.fromkeys(_uuid(x) for x in (row["shared_parents"] or [])))
            except (ValueError, TypeError):
                return False
            if len(parents) + len(shared) > MAX_VISITED or len(pending) + len(parents) + len(shared) > MAX_VISITED * 4:
                return False
            pending.extend(("source", source_owner, parent, False) for parent in reversed(parents))
            pending.extend(("publication", None, publication, False) for publication in reversed(shared))
            continue

        raw_file = await db.fetchrow(
            "SELECT id,owner_id,deleted_at FROM user_files "
            "WHERE tenant_id=$1 AND owner_id=$2 AND id=$3" + suffix,
            tenant, source_owner, identifier)
        if raw_file is not None:
            if raw_file["deleted_at"] is not None:
                return False
            continue

        interaction = await db.fetchrow(
            """SELECT id,owner_id,state,deleted_at,parent_id,sovereign_source_ids
               FROM interaction_logs WHERE tenant_id=$1 AND owner_id=$2 AND id=$3""" + suffix,
            tenant, source_owner, identifier)
        if interaction is None or interaction["deleted_at"] is not None or interaction["state"] != "complete":
            return False
        files = await db.fetch(
            "SELECT file_id FROM interaction_files "
            "WHERE tenant_id=$1 AND owner_id=$2 AND interaction_id=$3" + suffix,
            tenant, source_owner, identifier)
        try:
            children = [_uuid(row["file_id"]) for row in files]
            children.extend(_uuid(value) for value in (interaction["sovereign_source_ids"] or []))
            if interaction["parent_id"] is not None:
                children.append(_uuid(interaction["parent_id"]))
            children = list(dict.fromkeys(children))
        except (ValueError, TypeError):
            return False
        if len(children) > MAX_VISITED or len(pending) + len(children) > MAX_VISITED * 4:
            return False
        pending.extend(("source", source_owner, child, False) for child in reversed(children))
    return True
