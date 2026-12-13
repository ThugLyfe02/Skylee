"""Authorization traversal contract tests; actual SQL/RLS needs a real database."""
from __future__ import annotations

import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

from skylee.sovereign.lineage import MAX_VISITED, source_live


class ScopedDatabase:
    """In-memory rows enforce the exact tenant/owner query arguments in tests."""
    def __init__(self):
        self.records = {}
        self.files = {}
        self.interactions = {}
        self.attachments = {}
        self.consents = {}
        self.publications = {}
        self.queries = []

    async def fetchrow(self, sql, *args):
        self.queries.append((sql, args))
        if "FROM sovereign_contributions s" in sql:
            item = self.publications.get(args)
            if item is None:
                return None
            consent = self.consents.get((args[0], item["owner_id"], item["scope"]))
            source = self.records.get((args[0], item["owner_id"], item["record_id"]))
            if consent is None or source is None:
                return None
            return {**item, **consent, "record_state": source["state"]}
        if "FROM sovereign_consents " in sql:
            return self.consents.get(args)
        if "FROM sovereign_records " in sql:
            return self.records.get(args)
        if "FROM user_files " in sql:
            return self.files.get(args)
        if "FROM interaction_logs " in sql:
            return self.interactions.get(args)
        raise AssertionError("unexpected query")

    async def fetch(self, sql, *args):
        self.queries.append((sql, args))
        if "FROM interaction_files " not in sql:
            raise AssertionError("unexpected query")
        return [{"file_id": fid} for fid in self.attachments.get(args, [])]

    def record(self, ctx, *, owner=None, **changes):
        owner = owner or ctx.owner
        rid = uuid4()
        self.records[(ctx.tenant, owner, rid)] = {
            "id": rid, "owner_id": owner, "state": "active", "task_id": None, "generation": None,
            "parents": [], "shared_parents": [], "consent_scopes": [], "has_envelope": True, **changes}
        return rid

    def file(self, ctx, *, owner=None, deleted=False):
        owner = owner or ctx.owner
        rid = uuid4()
        self.files[(ctx.tenant, owner, rid)] = {"id": rid, "owner_id": owner,
                                              "deleted_at": datetime.now(timezone.utc) if deleted else None}
        return rid

    def interaction(self, ctx, *, owner=None, **changes):
        owner = owner or ctx.owner
        rid = uuid4()
        self.interactions[(ctx.tenant, owner, rid)] = {"id": rid, "owner_id": owner,
            "state": "complete", "deleted_at": None, "parent_id": None, "sovereign_source_ids": [], **changes}
        return rid

    def publication(self, ctx, source, owner, scope="shared_patterns", **changes):
        rid = uuid4()
        self.consents[(ctx.tenant, owner, scope)] = {"enabled": True, "revision": 4}
        self.publications[(ctx.tenant, rid)] = {"id": rid, "owner_id": owner, "scope": scope,
            "record_id": source, "consent_revision": 4, "withdrawn_at": None, "unexpired": True, **changes}
        return rid


def context():
    return SimpleNamespace(tenant=uuid4(), owner=uuid4(), task_id=None, generation=None)


class LineageAuthorizationTests(unittest.IsolatedAsyncioTestCase):
    async def test_private_sources_never_cross_owner_or_tenant(self):
        ctx, db = context(), ScopedDatabase()
        fid = db.file(ctx)
        self.assertTrue(await source_live(ctx, db, fid))
        stranger = SimpleNamespace(**{**vars(ctx), "owner": uuid4()})
        other_tenant = SimpleNamespace(**{**vars(ctx), "tenant": uuid4()})
        self.assertFalse(await source_live(stranger, db, fid))
        self.assertFalse(await source_live(other_tenant, db, fid))
        graph = db.record(ctx, parents=[db.file(ctx, owner=stranger.owner)])
        self.assertFalse(await source_live(ctx, db, graph))

    async def test_revoked_missing_and_payloadless_records_are_not_live(self):
        ctx, db = context(), ScopedDatabase()
        self.assertFalse(await source_live(ctx, db, uuid4()))
        for change in ({"state": "revoked"}, {"has_envelope": False}):
            record = db.record(ctx, **change)
            self.assertFalse(await source_live(ctx, db, record))

    async def test_staged_record_is_only_visible_in_exact_owner_task_generation(self):
        ctx, db = context(), ScopedDatabase()
        ctx.task_id, ctx.generation = uuid4(), uuid4()
        record = db.record(ctx, state="staged", task_id=ctx.task_id, generation=ctx.generation)
        self.assertTrue(await source_live(ctx, db, record))
        old = SimpleNamespace(**{**vars(ctx), "generation": uuid4()})
        self.assertFalse(await source_live(old, db, record))
        db.records[(ctx.tenant, ctx.owner, record)]["state"] = "active"
        self.assertTrue(await source_live(old, db, record))

    async def test_all_inherited_source_scopes_must_remain_enabled(self):
        ctx, db = context(), ScopedDatabase()
        parent = db.record(ctx, consent_scopes=["memory", "training"])
        child = db.record(ctx, parents=[parent])
        db.consents[(ctx.tenant, ctx.owner, "memory")] = {"enabled": True, "revision": 1}
        db.consents[(ctx.tenant, ctx.owner, "training")] = {"enabled": False, "revision": 2}
        self.assertFalse(await source_live(ctx, db, child))
        db.consents[(ctx.tenant, ctx.owner, "training")]["enabled"] = True
        self.assertTrue(await source_live(ctx, db, child))

    async def test_approved_publication_can_change_source_owner(self):
        ctx, db = context(), ScopedDatabase()
        contributor = uuid4()
        source = db.record(ctx, owner=contributor, parents=[db.file(ctx, owner=contributor)])
        publication = db.publication(ctx, source, contributor)
        derived = db.record(ctx, shared_parents=[publication])
        self.assertTrue(await source_live(ctx, db, derived))
        self.assertFalse(await source_live(ctx, db, source))

    async def test_publication_requires_live_revision_expiry_and_source(self):
        for invalid in ({"unexpired": False}, {"withdrawn_at": datetime.now(timezone.utc)},
                        {"consent_revision": 3}, {"scope": "private"}):
            ctx, db = context(), ScopedDatabase()
            contributor = uuid4()
            source = db.record(ctx, owner=contributor)
            publication = db.publication(ctx, source, contributor, **invalid)
            derived = db.record(ctx, shared_parents=[publication])
            self.assertFalse(await source_live(ctx, db, derived))

    async def test_publication_does_not_publish_a_same_task_staged_record(self):
        ctx, db = context(), ScopedDatabase()
        ctx.task_id, ctx.generation = uuid4(), uuid4()
        source = db.record(ctx, state="staged", task_id=ctx.task_id, generation=ctx.generation)
        publication = db.publication(ctx, source, ctx.owner)
        derived = db.record(ctx, shared_parents=[publication])
        self.assertFalse(await source_live(ctx, db, derived))

    async def test_republication_checks_transitive_shared_expiry(self):
        ctx, db = context(), ScopedDatabase()
        first_owner, second_owner = uuid4(), uuid4()
        first = db.record(ctx, owner=first_owner)
        original = db.publication(ctx, first, first_owner)
        second = db.record(ctx, owner=second_owner, shared_parents=[original])
        republished = db.publication(ctx, second, second_owner)
        derived = db.record(ctx, shared_parents=[republished])
        self.assertTrue(await source_live(ctx, db, derived))
        db.publications[(ctx.tenant, original)]["unexpired"] = False
        self.assertFalse(await source_live(ctx, db, derived))
        self.assertEqual(db.records[(ctx.tenant, ctx.owner, derived)]["state"], "active")

    async def test_interaction_uses_relational_files_branch_and_memory_dependencies(self):
        ctx, db = context(), ScopedDatabase()
        fid = db.file(ctx)
        prior = db.interaction(ctx)
        memory = db.record(ctx)
        interaction = db.interaction(ctx, parent_id=prior, sovereign_source_ids=[memory])
        db.attachments[(ctx.tenant, ctx.owner, interaction)] = [fid]
        derived = db.record(ctx, parents=[interaction])
        self.assertTrue(await source_live(ctx, db, derived))
        for table, key, field, invalid in (
            (db.files, (ctx.tenant, ctx.owner, fid), "deleted_at", datetime.now(timezone.utc)),
            (db.interactions, (ctx.tenant, ctx.owner, prior), "deleted_at", datetime.now(timezone.utc)),
            (db.records, (ctx.tenant, ctx.owner, memory), "state", "revoked")):
            old = table[key][field]
            table[key][field] = invalid
            self.assertFalse(await source_live(ctx, db, derived))
            table[key][field] = old

    async def test_interaction_requires_complete_and_owner_scoped_attachments(self):
        ctx, db = context(), ScopedDatabase()
        record = db.interaction(ctx, state="streaming")
        self.assertFalse(await source_live(ctx, db, record))
        db.interactions[(ctx.tenant, ctx.owner, record)]["state"] = "complete"
        db.attachments[(ctx.tenant, ctx.owner, record)] = [db.file(ctx, owner=uuid4())]
        self.assertFalse(await source_live(ctx, db, record))

    async def test_cycles_rejected_but_shared_dag_parents_are_allowed(self):
        ctx, db = context(), ScopedDatabase()
        leaf = db.file(ctx)
        left = db.record(ctx, parents=[leaf])
        right = db.record(ctx, parents=[leaf])
        root = db.record(ctx, parents=[left, right])
        self.assertTrue(await source_live(ctx, db, root))
        db.records[(ctx.tenant, ctx.owner, left)]["parents"] = [right]
        db.records[(ctx.tenant, ctx.owner, right)]["parents"] = [left]
        self.assertFalse(await source_live(ctx, db, root))

    async def test_traversal_is_iterative_and_bounded(self):
        ctx, db = context(), ScopedDatabase()
        source = db.file(ctx)
        for _ in range(MAX_VISITED - 1):
            source = db.record(ctx, parents=[source])
        self.assertTrue(await source_live(ctx, db, source))
        source = db.record(ctx, parents=[source])
        self.assertFalse(await source_live(ctx, db, source))

    async def test_commit_locking_locks_rows_not_aggregates(self):
        ctx, db = context(), ScopedDatabase()
        contributor = uuid4()
        external = db.record(ctx, owner=contributor, consent_scopes=["memory"])
        db.consents[(ctx.tenant, contributor, "memory")] = {"enabled": True, "revision": 1}
        publication = db.publication(ctx, external, contributor)
        turn = db.interaction(ctx)
        db.attachments[(ctx.tenant, ctx.owner, turn)] = [db.file(ctx)]
        root = db.record(ctx, parents=[turn], shared_parents=[publication])
        self.assertTrue(await source_live(ctx, db, root, lock=True))
        self.assertTrue(all("FOR SHARE" in sql for sql, _args in db.queries))
        self.assertTrue(all("count(" not in sql.lower() for sql, _args in db.queries))
        self.assertTrue(all(args[0] == ctx.tenant for _sql, args in db.queries))

    async def test_database_failure_is_never_a_positive_authorization(self):
        class BrokenDatabase:
            async def fetchrow(self, *args):
                raise RuntimeError("database unavailable")

        with self.assertRaises(RuntimeError):
            await source_live(context(), BrokenDatabase(), uuid4())


if __name__ == "__main__":
    unittest.main()
