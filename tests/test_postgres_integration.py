"""Opt-in integration against an exclusively allocated disposable *_test database.

Apply db/schema.sql first as its owner, then set:
  SKYLEE_RUN_DATABASE_TESTS=1
  SKYLEE_TEST_DB_OWNER_URL / SKYLEE_TEST_DB_APP_URL / SKYLEE_TEST_DB_WORKER_URL
Run with PYTHONPATH=backend python -m unittest discover -s tests -p 'test_postgres_integration.py' -v.

Tests use actual PostgreSQL roles, encryption, Store, ServiceContext and queue
functions. They create synthetic UUID-scoped fixtures and leave them for audit;
destroy the entire disposable database after inspecting the results.
"""
from __future__ import annotations

import asyncio
import base64
import importlib.util
import os
from types import SimpleNamespace
import unittest
from uuid import uuid4


ENABLED = os.getenv("SKYLEE_RUN_DATABASE_TESTS") == "1" and all(os.getenv(key) for key in
    ("SKYLEE_TEST_DB_OWNER_URL", "SKYLEE_TEST_DB_APP_URL", "SKYLEE_TEST_DB_WORKER_URL"))


@unittest.skipUnless(ENABLED and importlib.util.find_spec("asyncpg"),
                     "Requires explicit disposable PostgreSQL owner/app/worker test DSNs")
class PostgreSQLIntegration(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncpg
        from skylee.crypto import Vault
        from skylee.db import connect
        self.asyncpg = asyncpg
        self.pools = []
        for role in ("OWNER", "APP", "WORKER"):
            pool = await connect(os.environ[f"SKYLEE_TEST_DB_{role}_URL"])
            self.pools.append(pool)
            async with pool.acquire() as connection:
                name = await connection.fetchval("SELECT current_database()")
                if not name.endswith("_test"):
                    for opened in self.pools:
                        await opened.close()
                    raise RuntimeError("Integration suite refuses a database without the _test suffix")
        self.admin, self.app, self.worker = self.pools
        self.tenant, self.other_tenant = uuid4(), uuid4()
        self.owner, self.other_owner, self.foreign_owner = uuid4(), uuid4(), uuid4()
        async with self.admin.acquire() as db:
            await db.executemany("INSERT INTO tenants(id) VALUES($1)", [(self.tenant,), (self.other_tenant,)])
            await db.executemany("INSERT INTO users(tenant_id,id) VALUES($1,$2)",
                                 [(self.tenant, self.owner), (self.tenant, self.other_owner),
                                  (self.other_tenant, self.foreign_owner)])
        self.settings = SimpleNamespace(mode="local", kms=None,
            master=base64.urlsafe_b64encode(os.urandom(32)).decode(), graph_link_key=os.urandom(32))
        self.vault = Vault(self.settings)

    async def asyncTearDown(self):
        for pool in self.pools:
            await pool.close()

    def context(self, *, tenant=None, owner=None, pool=None, **kwargs):
        from skylee.sovereign.common import BudgetRouter, ServiceContext
        return ServiceContext(tenant or self.tenant, owner or self.owner, self.settings,
                              None, BudgetRouter(None), self.vault, pool or self.app, None, **kwargs)

    async def test_actual_roles_tenant_rls_and_transaction_scope_reset(self):
        from skylee.db import scoped
        async with self.app.acquire() as db:
            role = await db.fetchrow("SELECT current_user AS name,rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user")
            self.assertEqual(role["name"], "skylee_app")
            self.assertFalse(role["rolsuper"])
            self.assertFalse(role["rolbypassrls"])
            self.assertEqual(await db.fetchval("SELECT count(*) FROM users"), 0)
        async with scoped(self.app, self.tenant) as db:
            ids = set(await db.fetch("SELECT tenant_id FROM users"))
            self.assertTrue(ids)
            self.assertTrue(all(row["tenant_id"] == self.tenant for row in ids))
            self.assertEqual(await db.fetchval("SELECT count(*) FROM users WHERE tenant_id=$1", self.other_tenant), 0)
        async with self.app.acquire() as db:
            self.assertEqual(await db.fetchval("SELECT count(*) FROM users"), 0)
        with self.assertRaises(self.asyncpg.InsufficientPrivilegeError):
            async with scoped(self.app, self.tenant) as db:
                await db.execute("INSERT INTO users(tenant_id,id) VALUES($1,$2)", self.other_tenant, uuid4())

    async def test_app_cannot_claim_jobs_or_rewrite_audit(self):
        from skylee.db import audit, scoped
        with self.assertRaises(self.asyncpg.InsufficientPrivilegeError):
            async with self.app.acquire() as db:
                await db.fetch("SELECT * FROM claim_job()")
        async with scoped(self.app, self.tenant) as db:
            await audit(db, self.tenant, self.owner, "integration.synthetic.event")
        with self.assertRaises(self.asyncpg.InsufficientPrivilegeError):
            async with scoped(self.app, self.tenant) as db:
                await db.execute("UPDATE platform_audit_events SET event_type='tampered' WHERE tenant_id=$1", self.tenant)

    async def test_encrypted_store_enforces_owner_and_parent_isolation(self):
        from skylee.sovereign.store import RecordUnavailable
        own = self.context()
        secret = "synthetic integration payload with exact arithmetic"
        record = await own.store.create("integration_record", {"value": secret}, parents=[], metadata={"test": True})
        self.assertEqual((await own.store.get(record))["payload"]["value"], secret)
        async with self.admin.acquire() as db:
            envelope = await db.fetchval("SELECT envelope FROM sovereign_records WHERE tenant_id=$1 AND id=$2", self.tenant, record)
            self.assertNotIn(secret.encode(), envelope)
        for ctx in (self.context(owner=self.other_owner), self.context(tenant=self.other_tenant, owner=self.foreign_owner)):
            with self.assertRaises(RecordUnavailable):
                await ctx.store.get(record)
            with self.assertRaises(RecordUnavailable):
                await ctx.store.create("integration_child", {"value": "must not publish"}, parents=[record])

    async def test_consent_revision_fences_publication(self):
        from skylee.sovereign.common import ConsentRequired
        async with self.admin.acquire() as db:
            await db.execute("INSERT INTO sovereign_consents(tenant_id,owner_id,scope,enabled) VALUES($1,$2,'training',true)",
                             self.tenant, self.owner)
        ctx = self.context()
        await ctx.require_consent("training")
        async with self.admin.acquire() as db:
            await db.execute("UPDATE sovereign_consents SET revision=revision+1,enabled=false WHERE tenant_id=$1 AND owner_id=$2 AND scope='training'",
                             self.tenant, self.owner)
        with self.assertRaises(ConsentRequired):
            await ctx.store.create("integration_rejected", {"must_publish": False})
        async with self.admin.acquire() as db:
            self.assertEqual(await db.fetchval("SELECT count(*) FROM sovereign_records WHERE tenant_id=$1 AND owner_id=$2", self.tenant, self.owner), 0)

    async def test_job_lease_generation_and_staged_visibility(self):
        from skylee.sovereign.common import LeaseLost
        from skylee.sovereign.store import RecordUnavailable
        task, job, generation = uuid4(), uuid4(), uuid4()
        async with self.admin.acquire() as db:
            await db.execute("""INSERT INTO sovereign_tasks(tenant_id,id,owner_id,operation,payload_cipher,request_hash,idempotency_key,consent_snapshot,state,generation)
                                VALUES($1,$2,$3,'formal.solve',$4,$5,$6,'{}','running',$7)""",
                             self.tenant, task, self.owner, b"synthetic cipher", "0" * 64, uuid4(), generation)
            await db.execute("""INSERT INTO jobs(id,tenant_id,owner_id,kind,resource_id,status,attempts,lease_token,lease_until)
                                VALUES($1,$2,$3,'sovereign',$4,'running',1,$5,now()+interval '5 minutes')""",
                             job, self.tenant, self.owner, task, generation)
        ctx = self.context(pool=self.worker, task_id=task, job_id=job, generation=generation)
        staged = await ctx.store.create("integration_staged", {"phase": "not yet published"})
        self.assertEqual((await ctx.store.get(staged))["payload"]["phase"], "not yet published")
        with self.assertRaises(RecordUnavailable):
            await self.context().store.get(staged)
        next_generation = uuid4()
        async with self.admin.acquire() as db:
            await db.execute("UPDATE jobs SET lease_token=$2 WHERE id=$1", job, next_generation)
            await db.execute("UPDATE sovereign_tasks SET generation=$3 WHERE tenant_id=$1 AND id=$2", self.tenant, task, next_generation)
        with self.assertRaises(LeaseLost):
            await ctx.store.create("integration_stale", {"must_publish": False})
        with self.assertRaises(RecordUnavailable):
            await self.context(pool=self.worker, task_id=task, job_id=job, generation=next_generation).store.get(staged)

    async def test_atomic_queue_claim_has_one_winner(self):
        job = uuid4()
        async with self.admin.acquire() as db:
            await db.execute("""INSERT INTO jobs(id,tenant_id,owner_id,kind,resource_id,available_at)
                                VALUES($1,$2,$3,'sovereign',$4,'1900-01-01'::timestamptz)""",
                             job, self.tenant, self.owner, uuid4())

        async def claim():
            async with self.worker.acquire() as db:
                return await db.fetch("SELECT * FROM claim_job()")

        results = await asyncio.gather(claim(), claim())
        self.assertEqual(sum(row["id"] == job for result in results for row in result), 1)
        async with self.admin.acquire() as db:
            stored = await db.fetchrow("SELECT status,attempts,lease_token FROM jobs WHERE id=$1", job)
            self.assertEqual(stored["status"], "running")
            self.assertEqual(stored["attempts"], 1)
            self.assertIsNotNone(stored["lease_token"])

    async def test_owner_lineage_erasure_revokes_ciphertexts(self):
        from skylee.sovereign.store import RecordUnavailable
        ctx = self.context()
        parent = await ctx.store.create("integration_parent", {"value": "synthetic parent"})
        child = await ctx.store.create("integration_child", {"value": "synthetic derived value"}, parents=[parent])
        grandchild = await ctx.store.create("integration_grandchild", {"value": "synthetic transitive value"}, parents=[child])
        count = await ctx.store.erase(parent)
        self.assertEqual(count, 3)
        for identifier in (parent, child, grandchild):
            with self.assertRaises(RecordUnavailable):
                await self.context().store.get(identifier)
        async with self.admin.acquire() as db:
            rows = await db.fetch("SELECT state,envelope FROM sovereign_records WHERE tenant_id=$1 AND id=ANY($2::uuid[])",
                                  self.tenant, [parent, child, grandchild])
            self.assertTrue(all(row["state"] == "revoked" and row["envelope"] is None for row in rows))


    async def test_v8_failure_fences_and_owner_snapshot_actual_database(self):
        from skylee.db import scoped
        from skylee.sovereign.runtime_assurance import record_failure, snapshot
        task, job, generation, other_task = (uuid4() for _ in range(4))
        async with self.admin.acquire() as db:
            for identifier, owner in ((task,self.owner),(other_task,self.other_owner)):
                await db.execute("""INSERT INTO sovereign_tasks
                    (tenant_id,id,owner_id,operation,payload_cipher,request_hash,idempotency_key,consent_snapshot,state,generation)
                    VALUES($1,$2,$3,'formal.solve',$4,$5,$6,'{}','running',$7)""",
                    self.tenant,identifier,owner,b"synthetic cipher","0"*64,uuid4(),generation)
            await db.execute("""INSERT INTO jobs(id,tenant_id,owner_id,kind,resource_id,status,attempts,lease_token,lease_until)
                                VALUES($1,$2,$3,'sovereign',$4,'running',1,$5,now()+interval '5 minutes')""",
                             job,self.tenant,self.owner,task,generation)
        principal=SimpleNamespace(tenant=self.tenant,user=self.owner)
        other=SimpleNamespace(tenant=self.tenant,user=self.other_owner)
        data=dict(id=job,resource_id=task,lease_token=generation)
        ctx=self.context(pool=self.worker,task_id=task,job_id=job,generation=generation)
        staged=await ctx.store.create("integration_v8_stage",{"synthetic":True})
        async with scoped(self.app,self.tenant) as db:
            self.assertEqual((await snapshot(db,principal))["lifecycle"],{"active_lease":1})
            self.assertEqual((await snapshot(db,other))["lifecycle"],{"missing_job":1})
        async with scoped(self.worker,self.tenant) as db:
            self.assertEqual(await record_failure(db,other,data,"formal.solve",RuntimeError(),False),"lease_lost")
        async with self.admin.acquire() as db:
            await db.execute("UPDATE jobs SET lease_until=now()-interval '1 second' WHERE id=$1",job)
        async with scoped(self.worker,self.tenant) as db:
            self.assertEqual(await record_failure(db,principal,data,"formal.solve",RuntimeError(),False),"lease_lost")
        async with self.admin.acquire() as db:
            self.assertEqual(await db.fetchval("SELECT state FROM sovereign_tasks WHERE tenant_id=$1 AND id=$2",self.tenant,task),"running")
            self.assertEqual(await db.fetchval("SELECT state FROM sovereign_records WHERE tenant_id=$1 AND id=$2",self.tenant,staged),"staged")
            await db.execute("UPDATE jobs SET lease_until=now()+interval '5 minutes' WHERE id=$1",job)
        async with scoped(self.worker,self.tenant) as db:
            self.assertEqual(await record_failure(db,principal,data,"formal.solve",ValueError(),True),"failed")
        async with self.admin.acquire() as db:
            row=await db.fetchrow("SELECT state,finished_at FROM sovereign_tasks WHERE tenant_id=$1 AND id=$2",self.tenant,task)
            self.assertEqual(row["state"],"failed")
            self.assertIsNotNone(row["finished_at"])
            row=await db.fetchrow("SELECT state,envelope FROM sovereign_records WHERE tenant_id=$1 AND id=$2",self.tenant,staged)
            self.assertEqual(row["state"],"revoked")
            self.assertIsNone(row["envelope"])
        async with scoped(self.worker,self.tenant) as db:
            self.assertEqual(await record_failure(db,principal,data,"formal.solve",ValueError(),True),"superseded")

    async def test_v9_dossier_live_sources_owner_consent_and_replay(self):
        from skylee.sovereign.intelligence_dossier import DossierRequest, authorize_and_compile
        from skylee.sovereign.frontier_common import sha
        from skylee.sovereign.common import ConsentRequired
        from skylee.sovereign.store import RecordUnavailable
        async with self.admin.acquire() as db:
            await db.execute("INSERT INTO sovereign_consents(tenant_id,owner_id,scope,enabled) VALUES($1,$2,'memory',true),($1,$3,'memory',true)",self.tenant,self.owner,self.other_owner)
        ctx=self.context()
        payload={"text":"synthetic independently authorized source"}
        rid=await ctx.store.create("integration_dossier_source",payload)
        raw=dict(owner_approved=True,effective_at=100,known_at=100,
            claims=[dict(key="claim",required=True)],
            evidence=[dict(source_id=str(rid),payload_sha256=sha(payload),pointer="/text",
                           start=0,text=payload["text"])],
            revisions=[dict(key="claim",branch="origin",sequence=1,recorded_at=99,
                            valid_from=0,valid_until=200,status="quotation",
                            value=payload["text"],evidence_indices=[0])])
        report=await authorize_and_compile(self.context(),DossierRequest(**raw))
        self.assertTrue(report["required_evidence_ready"])
        self.assertFalse(report["factual_truth_verified"])
        replay=await authorize_and_compile(self.context(),DossierRequest(
            **raw,expected_report_sha256=report["report_sha256"]))
        self.assertEqual(report,replay)
        with self.assertRaises(RecordUnavailable):
            await authorize_and_compile(self.context(owner=self.other_owner),DossierRequest(**raw))
        async with self.admin.acquire() as db:
            await db.execute("UPDATE sovereign_consents SET enabled=false,revision=revision+1 WHERE tenant_id=$1 AND owner_id=$2 AND scope='memory'",self.tenant,self.owner)
        with self.assertRaises(ConsentRequired):
            await authorize_and_compile(self.context(),DossierRequest(**raw))
        async with self.admin.acquire() as db:
            await db.execute("UPDATE sovereign_consents SET enabled=true,revision=revision+1 WHERE tenant_id=$1 AND owner_id=$2 AND scope='memory'",self.tenant,self.owner)
        await self.context().store.erase(rid)
        with self.assertRaises(RecordUnavailable):
            await authorize_and_compile(self.context(),DossierRequest(**raw))

if __name__ == "__main__":
    unittest.main()
