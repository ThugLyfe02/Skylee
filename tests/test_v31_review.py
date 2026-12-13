"""Independent V3.1 integration review.

Unit tests use test-owned SQL/identity adapters. The optional engine test executes
the exact Store.describe SELECTs in real PostgreSQL single-user mode; it does
not claim network authentication, asyncpg protocol or concurrency coverage.
"""
from __future__ import annotations

import ast
import base64
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import inspect
import os
from pathlib import Path
import re
import subprocess
import textwrap
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

from fastapi import HTTPException
import pytest

from skylee import admin
from skylee.crypto import Vault
from skylee.sovereign import controller, service, store as store_module
from skylee.sovereign.common import BudgetRouter, ConsentRequired, ServiceContext
from skylee.sovereign.store import RecordUnavailable, Store


class AdmissionDatabase:
    """Test adapter for admission's reads/writes, not a substitute SQL engine."""
    def __init__(self, consents=None):
        self.consents = dict(consents or {})
        self.writes, self.reads = [], []

    @asynccontextmanager
    async def acquire(self):
        yield self

    @asynccontextmanager
    async def transaction(self):
        yield self

    async def execute(self, query, *args):
        self.writes.append((query, args))
        return "UPDATE 1"

    async def fetchrow(self, query, *args):
        self.reads.append((query, args))
        if "SELECT enabled,revision FROM sovereign_consents" in query:
            row = self.consents.get(args[2])
            return None if row is None else {"enabled": row[0], "revision": row[1]}
        if "request_hash" in query and "sovereign_tasks" in query:
            return None
        raise AssertionError("Unexpected admission row query")

    async def fetchval(self, query, *args):
        self.reads.append((query, args))
        if "count(*) FROM sovereign_tasks" in query:
            return 0
        if "FROM sovereign_consents" in query:
            row = self.consents.get(args[2])
            return 1 if row and row[0] and row[1] == args[3] else None
        if "append_audit" in query:
            return 1
        raise AssertionError("Unexpected admission scalar query")


class VaultSpy:
    def __init__(self, settings):
        self.real, self.sealed = Vault(settings), []

    def seal(self, value, aad):
        self.sealed.append(value)
        return self.real.seal(value, aad)

    def open(self, *args):
        raise AssertionError("Metadata admission must not decrypt source payloads")


def state_and_principal(database):
    settings = SimpleNamespace(mode="local", kms=None,
        master=base64.urlsafe_b64encode(os.urandom(32)).decode(), graph_link_key=os.urandom(32))
    state = SimpleNamespace(settings=settings, pool=database, models=None, router=None,
                            storage=None, vault=VaultSpy(settings))
    return state, SimpleNamespace(tenant=uuid4(), user=uuid4())


def simulation():
    return {"seed": 1, "samples": 100,
            "variables": [{"name": "x", "kind": "uniform", "low": 0, "high": 1}],
            "metrics": [{"name": "x", "expression": {"op": "var", "name": "x"},
                         "event_relation": "le", "event_threshold": 0.5}],
            "assumptions": "Synthetic independent uniform samples only."}


def queued_snapshot(database):
    insertion = next(args for query, args in database.writes if "INSERT INTO sovereign_tasks" in query)
    return insertion[7]


@pytest.mark.asyncio
@pytest.mark.parametrize("flags,expected", [
    ({"include_memory": True}, {"memory": 7}),
    ({"include_corrections": True}, {"memory": 7}),
    ({"simulation": simulation()}, {"simulation": 11}),
    ({"include_memory": True, "include_corrections": True, "simulation": simulation()},
     {"memory": 7, "simulation": 11}),
])
async def test_analysis_admission_captures_conditional_consent_revisions(monkeypatch, flags, expected):
    database = AdmissionDatabase({"memory": (True, 7), "simulation": (True, 11)})
    state, principal = state_and_principal(database)
    monkeypatch.setattr(service, "registry", lambda: {"intelligence.analyze": (controller, controller.Analyze, None)})
    await service.submit(state, principal, "intelligence.analyze", {"question": "Review the supplied assumptions", **flags}, uuid4())
    assert queued_snapshot(database) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("flags,consents", [
    ({"include_memory": True}, {"memory": (False, 8)}),
    ({"include_corrections": True}, {}),
    ({"simulation": simulation()}, {"simulation": (False, 12)}),
    ({"include_memory": True, "simulation": simulation()}, {"memory": (True, 7)}),
])
async def test_denied_conditional_consent_prevents_encryption_and_queue_mutation(monkeypatch, flags, consents):
    database = AdmissionDatabase(consents)
    state, principal = state_and_principal(database)
    monkeypatch.setattr(service, "registry", lambda: {"intelligence.analyze": (controller, controller.Analyze, None)})
    with pytest.raises(ConsentRequired):
        await service.submit(state, principal, "intelligence.analyze", {"question": "Check this proposal", **flags}, uuid4())
    assert not state.vault.sealed
    assert not any("INSERT INTO" in query for query, _ in database.writes)


@pytest.mark.asyncio
async def test_queued_analysis_cannot_rebind_to_reenabled_consent_revision(monkeypatch):
    database = AdmissionDatabase({"memory": (True, 7)})
    state, principal = state_and_principal(database)
    monkeypatch.setattr(service, "registry", lambda: {"intelligence.analyze": (controller, controller.Analyze, None)})
    await service.submit(state, principal, "intelligence.analyze", {"question": "Recall a project", "include_memory": True}, uuid4())
    saved = dict(queued_snapshot(database))
    assert saved == {"memory": 7}
    # The consent endpoint advances once for revocation and once for re-enablement.
    database.consents["memory"] = (True, 9)
    worker_context = ServiceContext(principal.tenant, principal.user, state.settings, None,
        BudgetRouter(None), state.vault, database, None, consent_snapshot=saved)
    with pytest.raises(ConsentRequired):
        await worker_context.fence(database)
    with pytest.raises(ConsentRequired):
        await worker_context.require_consent("memory")


@pytest.mark.asyncio
async def test_analysis_without_optional_uses_does_not_require_unrelated_consent(monkeypatch):
    database = AdmissionDatabase()
    state, principal = state_and_principal(database)
    monkeypatch.setattr(service, "registry", lambda: {"intelligence.analyze": (controller, controller.Analyze, None)})
    await service.submit(state, principal, "intelligence.analyze", {"question": "Explain a bounded queue", "assurance": "direct"}, uuid4())
    assert queued_snapshot(database) == {}
    assert not any("sovereign_consents" in query for query, _ in database.reads)


class DescriptorDatabase:
    def __init__(self, record=None, file=None, interaction=None, files=()):
        self.record, self.file, self.interaction, self.files = record, file, interaction, files
        self.queries = []

    async def fetchrow(self, query, *args):
        self.queries.append((query, args))
        if "FROM sovereign_records" in query:
            return self.record
        if "FROM user_files" in query:
            return self.file
        if "FROM interaction_logs" in query:
            return self.interaction
        raise AssertionError("Unexpected descriptor query")

    async def fetch(self, query, *args):
        self.queries.append((query, args))
        if "FROM interaction_files" in query:
            return [{"file_id": rid} for rid in self.files]
        if "SELECT consent_scopes" in query:
            return [{"consent_scopes": ["simulation"]}]
        raise AssertionError("Unexpected descriptor list query")

    async def execute(self, query, *args):
        self.queries.append((query, args))
        return "UPDATE 1"

    async def fetchval(self, query, *args):
        self.queries.append((query, args))
        if "append_audit" in query:
            return 1
        raise AssertionError("Unexpected descriptor scalar query")


def descriptor_context(monkeypatch, database):
    state, principal = state_and_principal(database)
    ctx = ServiceContext(principal.tenant, principal.user, state.settings, None,
        BudgetRouter(None), state.vault, database, None)

    @asynccontextmanager
    async def scope(pool, tenant):
        assert pool is database and tenant == principal.tenant
        yield database

    monkeypatch.setattr(store_module, "scoped", scope)
    monkeypatch.setattr(ctx.store, "_source_live", AsyncMock(return_value=True))
    monkeypatch.setattr(ctx, "fence", AsyncMock())
    return ctx


def record_descriptor(identifier, **overrides):
    return {"id": identifier, "kind": "intelligence.analysis", "parents": [],
            "created_at": datetime.now(timezone.utc), "content_hash": "a" * 64,
            "encrypted_bytes": 1024, **overrides}


@pytest.mark.asyncio
async def test_describe_returns_metadata_and_checks_kind_without_decrypting(monkeypatch):
    rid = uuid4()
    database = DescriptorDatabase(record=record_descriptor(rid))
    ctx = descriptor_context(monkeypatch, database)
    descriptor = await ctx.store.describe(rid, kind="intelligence.analysis")
    assert set(descriptor) == {"id", "kind", "parents", "created_at", "content_hash", "metadata"}
    assert descriptor["metadata"] == {"encrypted_bytes": 1024}
    assert "payload" not in descriptor and rid in ctx.read_sources
    ctx.store._source_live.assert_awaited_with(database, rid, lock=True)
    for _, parameters in database.queries:
        assert parameters[:3] == (ctx.tenant, ctx.owner, rid)
    with pytest.raises(RecordUnavailable):
        await ctx.store.describe(rid, kind="execution_result")


@pytest.mark.asyncio
async def test_describe_denies_withdrawn_ancestry_before_metadata_or_decryption(monkeypatch):
    database = DescriptorDatabase(record=record_descriptor(uuid4()))
    ctx = descriptor_context(monkeypatch, database)
    ctx.store._source_live.return_value = False
    with pytest.raises(RecordUnavailable):
        await ctx.store.describe(uuid4())
    assert database.queries == [] and not ctx.read_sources


@pytest.mark.asyncio
async def test_interaction_descriptor_uses_actual_conversation_and_deduplicated_lineage(monkeypatch):
    rid, parent, file, record, conversation = (uuid4() for _ in range(5))
    database = DescriptorDatabase(interaction={"id": rid, "parent_id": parent, "conversation_id": conversation,
        "sovereign_source_ids": [record, file, parent], "created_at": datetime.now(timezone.utc), "encrypted_bytes": 57}, files=[file])
    ctx = descriptor_context(monkeypatch, database)
    value = await ctx.store.describe(rid, kind="source.interaction")
    assert value["parents"] == [str(record), str(file), str(parent)]
    assert value["metadata"] == {"state": "complete", "conversation_id": str(conversation), "encrypted_bytes": 57}


@pytest.mark.asyncio
async def test_create_authorizes_parent_metadata_without_loading_parent_payload(monkeypatch):
    rid = uuid4()
    database = DescriptorDatabase(record=record_descriptor(rid, encrypted_bytes=10 * 1024 * 1024))
    ctx = descriptor_context(monkeypatch, database)
    monkeypatch.setattr(ctx.store, "get", AsyncMock(side_effect=AssertionError("Do not decrypt a parent merely to create lineage")))
    child = await ctx.store.create("review.result", {"summary": "New bounded content"}, parents=[rid])
    assert child in ctx.read_sources and rid in ctx.read_sources
    assert len(ctx.vault.sealed) == 1 and ctx.vault.sealed[0]["payload"]["summary"] == "New bounded content"
    inherited = next(args for query, args in database.queries if "SET consent_scopes=$4" in query)
    assert inherited[3] == ["simulation"]


class ReviewDatabase:
    def __init__(self, owner, interaction):
        self.owner, self.interaction, self.updates = owner, interaction, []

    async def fetchrow(self, query, *args):
        if "FROM few_shot_examples" in query:
            return {"owner_id": self.owner, "interaction_id": self.interaction}
        if "FROM inspection_grants" in query:
            return {"owner_id": self.owner}
        raise AssertionError("Unexpected review query")

    async def execute(self, query, *args):
        self.updates.append((query, args))
        return "UPDATE 1"


@pytest.mark.asyncio
@pytest.mark.parametrize("approve", [True, False])
async def test_independent_admin_cannot_approve_withdrawn_source_but_can_reject(monkeypatch, approve):
    routers = []
    admin.mount_admin(SimpleNamespace(include_router=routers.append))
    endpoint = next(route.endpoint for router in routers for route in router.routes
                    if getattr(route, "path", None) == "/v1/admin/examples/{eid}/review")
    principal = SimpleNamespace(tenant=uuid4(), user=uuid4())
    owner, interaction = uuid4(), uuid4()
    database = ReviewDatabase(owner, interaction)

    @asynccontextmanager
    async def scope(pool, tenant):
        assert pool is database and tenant == principal.tenant
        yield database

    monkeypatch.setattr(admin, "scoped", scope)
    source = AsyncMock(return_value=False)
    log = AsyncMock()
    monkeypatch.setattr(admin, "source_live", source)
    monkeypatch.setattr(admin, "log_access", log)
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(pool=database)))
    body = admin.ReviewBody(approve=approve, purpose="Independent regression review")
    if approve:
        with pytest.raises(HTTPException) as raised:
            await endpoint(uuid4(), body, request, uuid4(), principal)
        assert raised.value.status_code == 409 and not database.updates
        assert source.await_args.args[0].owner == owner
        assert source.await_args.args[0].tenant == principal.tenant
        assert source.await_args.kwargs["lock"] is True
        log.assert_not_awaited()
    else:
        assert await endpoint(uuid4(), body, request, uuid4(), principal) == {"ok": True}
        source.assert_not_awaited()
        assert database.updates[0][1][2] == "rejected"
        log.assert_awaited_once()


def descriptor_queries():
    """Extract the executed query literals, avoiding a stale handwritten copy."""
    parsed = ast.parse(textwrap.dedent(inspect.getsource(Store.describe)))
    queries = {}
    for node in ast.walk(parsed):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"fetchrow", "fetch"} and node.args
                and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            query = node.args[0].value
            for name in ("sovereign_records", "user_files", "interaction_logs", "interaction_files"):
                if "FROM " + name in query:
                    queries[name] = query
    assert set(queries) == {"sovereign_records", "user_files", "interaction_logs", "interaction_files"}
    return queries


def postgres_descriptor_sql():
    ids = {name: uuid4() for name in ("tenant", "foreign_tenant", "owner", "other_owner", "foreign_owner", "record",
        "staged", "task", "generation", "stale_generation", "file", "empty_file", "interaction", "incomplete", "parent", "conversation")}
    queries = descriptor_queries()

    def val(name):
        return f"'{ids[name]}'::uuid"

    def bind(kind, rid, *, tenant="tenant", owner="owner", staged=False, stale=False):
        values = {1: val(tenant), 2: val(owner), 3: val(rid),
                  4: val("task") if staged else "NULL::uuid",
                  5: val("stale_generation" if stale else "generation") if staged else "NULL::uuid"}
        return re.sub(r"\$(\d+)", lambda match: values[int(match[1])], queries[kind])

    def assertion(query, predicate, message):
        return f"IF NOT (SELECT {predicate} FROM ({query}) checked) THEN RAISE EXCEPTION '{message}'; END IF;\n"

    prefix = f"""BEGIN;
SET LOCAL search_path=skylee,public,pg_temp;
DO $$ BEGIN
 IF current_database() NOT LIKE '%\\_test' ESCAPE '\\' THEN RAISE EXCEPTION 'Disposable *_test database required'; END IF;
 IF 'skylee.users'::regclass::oid < 16384 THEN RAISE EXCEPTION 'Single-user bootstrap OIDs cannot exercise representative RLS'; END IF;
END $$;
INSERT INTO tenants(id) VALUES({val('tenant')}),({val('foreign_tenant')});
INSERT INTO users(tenant_id,id) VALUES({val('tenant')},{val('owner')}),({val('tenant')},{val('other_owner')}),({val('foreign_tenant')},{val('foreign_owner')});
INSERT INTO sovereign_tasks(tenant_id,id,owner_id,operation,payload_cipher,request_hash,idempotency_key,consent_snapshot,state,generation)
VALUES({val('tenant')},{val('task')},{val('owner')},'intelligence.analyze','x'::bytea,repeat('0',64),gen_random_uuid(),'{{}}','running',{val('generation')});
INSERT INTO sovereign_records(tenant_id,id,owner_id,kind,envelope,content_hash,parents,state,task_id,generation)
VALUES({val('tenant')},{val('record')},{val('owner')},'intelligence.analysis',decode(repeat('00',500),'hex'),repeat('0',64),'{{}}','active',NULL,NULL),
({val('tenant')},{val('staged')},{val('owner')},'intelligence.analysis','abc'::bytea,repeat('1',64),'{{}}','staged',{val('task')},{val('generation')}),
({val('foreign_tenant')},{val('record')},{val('foreign_owner')},'intelligence.analysis','secret'::bytea,repeat('2',64),'{{}}','active',NULL,NULL);
INSERT INTO user_files(tenant_id,id,owner_id,filename_cipher,mime_type,size_bytes,object_key,sha256,key_ref,state)
VALUES({val('tenant')},{val('file')},{val('owner')},'name'::bytea,'text/plain',50,'review-a-'||{val('file')}::text,repeat('a',64),'synthetic','ready'),
({val('tenant')},{val('empty_file')},{val('owner')},'empty'::bytea,'text/plain',0,'review-empty-'||{val('file')}::text,repeat('b',64),'synthetic','ready'),
({val('foreign_tenant')},{val('file')},{val('foreign_owner')},'foreign'::bytea,'text/plain',999,'review-b-'||{val('file')}::text,repeat('c',64),'synthetic','ready');
INSERT INTO document_pages(tenant_id,file_id,owner_id,page,parsed_cipher,parser,key_ref)
VALUES({val('tenant')},{val('file')},{val('owner')},1,'ab'::bytea,'synthetic','synthetic'),
({val('tenant')},{val('file')},{val('owner')},2,'cde'::bytea,'synthetic','synthetic'),
({val('foreign_tenant')},{val('file')},{val('foreign_owner')},1,decode(repeat('00',999),'hex'),'synthetic','synthetic');
INSERT INTO conversations(tenant_id,id,owner_id) VALUES({val('tenant')},{val('conversation')},{val('owner')});
INSERT INTO interaction_logs(tenant_id,id,owner_id,conversation_id,raw_cipher,key_ref,state,prompt_version)
VALUES({val('tenant')},{val('parent')},{val('owner')},{val('conversation')},'raw'::bytea,'synthetic','complete','synthetic');
INSERT INTO interaction_logs(tenant_id,id,owner_id,conversation_id,parent_id,raw_cipher,response_cipher,compiled_cipher,pii_cipher,key_ref,state,prompt_version,sovereign_source_ids)
VALUES({val('tenant')},{val('interaction')},{val('owner')},{val('conversation')},{val('parent')},'raw'::bytea,'text'::bytea,'whole'::bytea,'pi'::bytea,'synthetic','complete','synthetic',ARRAY[{val('record')}]),
({val('tenant')},{val('incomplete')},{val('owner')},{val('conversation')},NULL,'raw'::bytea,NULL,NULL,NULL,'synthetic','accepted','synthetic','{{}}');
INSERT INTO interaction_files VALUES({val('tenant')},{val('interaction')},{val('file')},{val('owner')});
SET LOCAL ROLE skylee_app;
SELECT set_config('skylee.tenant',{val('tenant')}::text,true);
DO $$ BEGIN
 IF current_user<>'skylee_app' OR current_setting('is_superuser')<>'off' OR NOT row_security_active('skylee.sovereign_records') THEN RAISE EXCEPTION 'Restricted-role RLS not active'; END IF;
"""
    checks = [
        (bind("sovereign_records", "record"), "count(*)=1 AND min(encrypted_bytes)=500", "Exact encrypted record length failed"),
        (bind("sovereign_records", "record", owner="other_owner"), "count(*)=0", "Wrong owner descriptor leaked"),
        (bind("sovereign_records", "record", tenant="foreign_tenant", owner="foreign_owner"), "count(*)=0", "RLS allowed foreign parameter scope"),
        (bind("sovereign_records", "staged"), "count(*)=0", "Staged output escaped current workflow"),
        (bind("sovereign_records", "staged", staged=True), "count(*)=1", "Current staged generation was denied"),
        (bind("sovereign_records", "staged", staged=True, stale=True), "count(*)=0", "Stale generation read succeeded"),
        (bind("user_files", "file"), "count(*)=1 AND min(parsed_encrypted_bytes)=5 AND min(pg_typeof(parsed_encrypted_bytes)::text)='bigint'", "Parsed byte aggregation leaked scope or wrong numeric type"),
        (bind("user_files", "empty_file"), "count(*)=1 AND min(parsed_encrypted_bytes)=0", "Empty parsed file sum must be integer zero"),
        (bind("user_files", "file", owner="other_owner"), "count(*)=0", "Wrong owner file descriptor leaked"),
        (bind("interaction_logs", "interaction"), f"count(*)=1 AND min(encrypted_bytes)=14 AND min(conversation_id::text)={val('conversation')}::text", "Interaction total or actual conversation failed"),
        (bind("interaction_logs", "incomplete"), "count(*)=0", "Incomplete interaction exposed descriptor"),
        (bind("interaction_files", "interaction"), f"count(*)=1 AND min(file_id::text)={val('file')}::text", "Attached source scope failed"),
        (bind("interaction_files", "interaction", owner="other_owner"), "count(*)=0", "Wrong owner attachment leaked"),
    ]
    result = prefix + "".join(assertion(*check) for check in checks)
    result += "END $$;\nSELECT 'SKYLEE_V31_DESCRIPTOR_CHECKS_PASSED:13' AS review_result;\nROLLBACK;\n"
    return result


@pytest.mark.skipif(not (os.getenv("SKYLEE_V31_SINGLE_USER_POSTGRES") and os.getenv("SKYLEE_V31_SINGLE_USER_DATA")),
                    reason="Explicit isolated single-user PostgreSQL executable and data directory required")
def test_store_descriptor_queries_in_actual_postgresql_engine():
    database = os.getenv("SKYLEE_V31_SINGLE_USER_DATABASE", "skylee_test")
    assert re.fullmatch(r"[a-z][a-z0-9_]*_test", database), "Refuse a non-test database"
    sql = postgres_descriptor_sql()
    if os.getenv("SKYLEE_V31_ENGINE_SQL"):
        Path(os.environ["SKYLEE_V31_ENGINE_SQL"]).write_text(sql)
    command = [os.environ["SKYLEE_V31_SINGLE_USER_POSTGRES"], "--single", "-D",
               os.environ["SKYLEE_V31_SINGLE_USER_DATA"], "-j", database]
    completed = subprocess.run(command, input=sql, text=True, capture_output=True, timeout=45, check=False)
    output = completed.stdout + completed.stderr
    if os.getenv("SKYLEE_V31_ENGINE_REPORT"):
        Path(os.environ["SKYLEE_V31_ENGINE_REPORT"]).write_text(output)
    assert completed.returncode == 0, output[-20000:]
    assert not re.search(r"\b(?:ERROR|FATAL|PANIC):", output), output[-20000:]
    assert "SKYLEE_V31_DESCRIPTOR_CHECKS_PASSED:13" in output, output[-20000:]
