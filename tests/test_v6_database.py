"""Opt-in actual PostgreSQL V6 royalty-budget and journal qualification.

Single-user checks exercise the additive migration, SQL parameter inference,
RLS/grants, composite owner keys and deferred conservation constraints. Network
tests use real owner/app/worker roles, encrypted Store, shared contributions,
ServiceContext effects and concurrent asyncpg transactions. Synthetic fixtures
do not represent real users, financial payments, model quality or provider use.
No test starts a server; the root validation driver supplies disposable engines.
"""
from __future__ import annotations

import ast
import asyncio
from datetime import datetime, timedelta, timezone
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import unittest
from uuid import UUID, uuid4

import pytest

import test_postgres_integration as postgres_cases

ROOT = Path(__file__).resolve().parents[1]
ENGINE = os.getenv("SKYLEE_V31_SINGLE_USER_POSTGRES")
DATA = os.getenv("SKYLEE_V31_SINGLE_USER_DATA")


def statements():
    queries = []
    for name in ("royalties.py", "royalty_state.py"):
        tree = ast.parse((ROOT/"backend/skylee/sovereign"/name).read_text())
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("fetch", "fetchrow", "fetchval", "execute") and node.args
                    and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
                query = node.args[0].value
                if "$" in query and query not in queries:
                    queries.append(query)
    for table in ("horizon_credit_pools", "horizon_credit_settlements", "horizon_credit_entries"):
        assert any(table in query for query in queries), table
    return "\n".join(f"PREPARE horizon_statement_{i} AS {query};" for i, query in enumerate(queries))


def checks():
    tenant, other_tenant, owner, beneficiary, other_owner = (str(uuid4()) for _ in range(5))
    pool, other_pool, expired_pool, journal = (str(uuid4()) for _ in range(4))
    outcome, attribution, receipt, second_outcome, second_attribution, second_receipt = (str(uuid4()) for _ in range(6))
    contribution_a, contribution_b = str(uuid4()), str(uuid4())
    records = ",".join(f"('{tenant}','{rid}','{owner}','intelligence.analysis','\\x01',repeat('a',64))"
        for rid in (outcome, attribution, receipt, second_outcome, second_attribution, second_receipt))

    def settlement(identifier, *, amount=10, payer=owner, pool_id=pool, outcome_id=second_outcome):
        return f"INSERT INTO horizon_credit_settlements(tenant_id,owner_id,id,pool_id,outcome_id,attribution_id,record_id,credits) VALUES('{tenant}','{payer}','{identifier}','{pool_id}','{outcome_id}','{second_attribution}','{second_receipt}',{amount});"

    def entry(identifier, *, amount=10, target=beneficiary, payer=owner, contribution=contribution_a):
        return f"INSERT INTO horizon_credit_entries(tenant_id,payer_id,journal_id,contribution_id,beneficiary_id,credits) VALUES('{tenant}','{payer}','{identifier}','{contribution}','{target}',{amount});"

    unpaired, mismatched, deficit, excess, missing, complete = (str(uuid4()) for _ in range(6))
    return f"""
BEGIN;
SET search_path=skylee,public;
CREATE TEMP TABLE horizon_checks(name text PRIMARY KEY);
CREATE FUNCTION pg_temp.horizon_true(label text,value boolean) RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN IF value IS NOT TRUE THEN RAISE EXCEPTION 'V6 assertion failed: %',label; END IF;
 INSERT INTO pg_temp.horizon_checks VALUES(label); END $$;
CREATE FUNCTION pg_temp.horizon_rejects(label text,statement text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE rejected boolean=false;
BEGIN BEGIN EXECUTE statement; EXCEPTION WHEN OTHERS THEN rejected=true; END;
 PERFORM pg_temp.horizon_true(label,rejected); END $$;
INSERT INTO tenants(id) VALUES('{tenant}'),('{other_tenant}');
INSERT INTO users(tenant_id,id) VALUES('{tenant}','{owner}'),('{tenant}','{beneficiary}'),('{tenant}','{other_owner}'),('{other_tenant}','{owner}');
INSERT INTO sovereign_records(tenant_id,id,owner_id,kind,envelope,content_hash) VALUES {records};
SELECT set_config('skylee.tenant','{tenant}',true);
SELECT pg_temp.horizon_true('app_cannot_fund_pool',NOT has_table_privilege('skylee_app','horizon_credit_pools','INSERT'));
SELECT pg_temp.horizon_true('app_cannot_settle',NOT has_table_privilege('skylee_app','horizon_credit_settlements','INSERT'));
SELECT pg_temp.horizon_true('app_cannot_award',NOT has_table_privilege('skylee_app','horizon_credit_entries','INSERT'));
SELECT pg_temp.horizon_true('worker_can_spend_only',has_column_privilege('skylee_worker','horizon_credit_pools','spent_credits','UPDATE') AND NOT has_column_privilege('skylee_worker','horizon_credit_pools','budget_credits','UPDATE'));
SELECT pg_temp.horizon_true('worker_cannot_delete_pool',NOT has_table_privilege('skylee_worker','horizon_credit_pools','DELETE'));
SELECT pg_temp.horizon_true('settlements_append_only',NOT has_table_privilege('skylee_worker','horizon_credit_settlements','UPDATE') AND NOT has_table_privilege('skylee_worker','horizon_credit_settlements','DELETE'));
SELECT pg_temp.horizon_true('entries_append_only',NOT has_table_privilege('skylee_worker','horizon_credit_entries','UPDATE') AND NOT has_table_privilege('skylee_worker','horizon_credit_entries','DELETE'));
SELECT pg_temp.horizon_true('four_conservation_triggers_deferred',(SELECT count(*)=4 FROM pg_trigger WHERE tgname IN ('horizon_credit_conservation','horizon_pool_conservation') AND tgdeferrable AND tginitdeferred AND NOT tgisinternal));
SET ROLE skylee_worker;
INSERT INTO horizon_credit_pools(tenant_id,owner_id,id,policy_sha256,budget_credits,expires_at)
 VALUES('{tenant}','{owner}','{pool}',repeat('b',64),100,clock_timestamp()+interval '1 hour'),
 ('{tenant}','{other_owner}','{other_pool}',repeat('c',64),100,clock_timestamp()+interval '1 hour'),
 ('{tenant}','{owner}','{expired_pool}',repeat('d',64),100,clock_timestamp()-interval '1 minute');
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.horizon_true('new_pool_has_zero_spending',(SELECT spent_credits=0 FROM horizon_credit_pools WHERE id='{pool}'));
SELECT pg_temp.horizon_rejects('pool_without_owner_denied',$q$INSERT INTO horizon_credit_pools(tenant_id,owner_id,id,policy_sha256,budget_credits,expires_at) VALUES('{tenant}','{uuid4()}','{uuid4()}',repeat('b',64),100,clock_timestamp()+interval '1 hour')$q$);
SELECT pg_temp.horizon_rejects('worker_cannot_raise_budget',$q$UPDATE horizon_credit_pools SET budget_credits=1000 WHERE id='{pool}'$q$);
SELECT pg_temp.horizon_rejects('worker_cannot_change_policy',$q$UPDATE horizon_credit_pools SET policy_sha256=repeat('f',64) WHERE id='{pool}'$q$);
SELECT pg_temp.horizon_rejects('empty_spending_update_denied',$q$UPDATE horizon_credit_pools SET spent_credits=0 WHERE id='{pool}'$q$);
SELECT pg_temp.horizon_rejects('unpaired_spend_rejected_at_constraint_check',$q$UPDATE horizon_credit_pools SET spent_credits=10 WHERE id='{pool}'; SET CONSTRAINTS ALL IMMEDIATE;$q$);
SELECT pg_temp.horizon_true('unpaired_spend_rolled_back',(SELECT spent_credits=0 FROM horizon_credit_pools WHERE id='{pool}'));
SELECT pg_temp.horizon_rejects('journal_without_pool_spend_denied',$q${settlement(unpaired)} {entry(unpaired)} SET CONSTRAINTS ALL IMMEDIATE;$q$);
SELECT pg_temp.horizon_rejects('pool_journal_amount_mismatch_denied',$q$UPDATE horizon_credit_pools SET spent_credits=20 WHERE id='{pool}'; {settlement(mismatched)} {entry(mismatched)} SET CONSTRAINTS ALL IMMEDIATE;$q$);
SELECT pg_temp.horizon_rejects('journal_deficit_denied',$q$UPDATE horizon_credit_pools SET spent_credits=10 WHERE id='{pool}'; {settlement(deficit)} {entry(deficit, amount=9)} SET CONSTRAINTS ALL IMMEDIATE;$q$);
SELECT pg_temp.horizon_rejects('journal_excess_denied',$q$UPDATE horizon_credit_pools SET spent_credits=10 WHERE id='{pool}'; {settlement(excess)} {entry(excess, amount=11)} SET CONSTRAINTS ALL IMMEDIATE;$q$);
SELECT pg_temp.horizon_rejects('journal_without_entries_denied',$q$UPDATE horizon_credit_pools SET spent_credits=10 WHERE id='{pool}'; {settlement(missing)} SET CONSTRAINTS ALL IMMEDIATE;$q$);
SELECT pg_temp.horizon_true('failed_journals_left_no_spending',(SELECT spent_credits=0 FROM horizon_credit_pools WHERE id='{pool}'));
SELECT pg_temp.horizon_true('failed_journals_left_no_entries',(SELECT count(*)=0 FROM horizon_credit_entries WHERE tenant_id='{tenant}'));
SELECT pg_temp.horizon_rejects('outcome_owner_composite_fk_denied',$q${settlement(str(uuid4()), payer=other_owner, pool_id=other_pool)}$q$);
SELECT pg_temp.horizon_rejects('expired_pool_cannot_spend',$q$UPDATE horizon_credit_pools SET spent_credits=10 WHERE id='{expired_pool}'$q$);
UPDATE horizon_credit_pools SET spent_credits=60 WHERE id='{pool}';
{settlement(journal, amount=60, outcome_id=outcome)}
{entry(journal, amount=40)}
{entry(journal, amount=20, contribution=contribution_b)}
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.horizon_true('valid_journal_conserves_credits',(SELECT credits=60 FROM horizon_credit_settlements WHERE id='{journal}') AND (SELECT sum(credits)=60 FROM horizon_credit_entries WHERE journal_id='{journal}') AND (SELECT spent_credits=60 FROM horizon_credit_pools WHERE id='{pool}'));
SELECT pg_temp.horizon_rejects('pool_cannot_refund',$q$UPDATE horizon_credit_pools SET spent_credits=59 WHERE id='{pool}'$q$);
SELECT pg_temp.horizon_rejects('pool_cannot_overspend',$q$UPDATE horizon_credit_pools SET spent_credits=101 WHERE id='{pool}'$q$);
SELECT pg_temp.horizon_rejects('same_outcome_cannot_be_rewarded_twice',$q${settlement(str(uuid4()), outcome_id=outcome)}$q$);
SELECT pg_temp.horizon_rejects('journal_entry_cannot_duplicate',$q${entry(journal, amount=40)}$q$);
SELECT pg_temp.horizon_rejects('unknown_beneficiary_denied',$q${entry(journal, amount=1, contribution=str(uuid4()), target=str(uuid4()))}$q$);
SELECT pg_temp.horizon_rejects('wrong_payer_journal_fk_denied',$q${entry(journal, amount=1, contribution=str(uuid4()), payer=other_owner)}$q$);
SELECT pg_temp.horizon_rejects('worker_cannot_rewrite_entry',$q$UPDATE horizon_credit_entries SET credits=100 WHERE journal_id='{journal}'$q$);
SELECT pg_temp.horizon_rejects('worker_cannot_delete_entry',$q$DELETE FROM horizon_credit_entries WHERE journal_id='{journal}'$q$);
SELECT pg_temp.horizon_rejects('worker_cannot_rewrite_settlement',$q$UPDATE horizon_credit_settlements SET credits=100 WHERE id='{journal}'$q$);
SELECT pg_temp.horizon_rejects('worker_cannot_delete_settlement',$q$DELETE FROM horizon_credit_settlements WHERE id='{journal}'$q$);
SELECT set_config('skylee.tenant','{other_tenant}',true);
SELECT pg_temp.horizon_true('foreign_pools_hidden',(SELECT count(*)=0 FROM horizon_credit_pools WHERE id='{pool}'));
SELECT pg_temp.horizon_true('foreign_journals_hidden',(SELECT count(*)=0 FROM horizon_credit_settlements WHERE id='{journal}'));
SELECT pg_temp.horizon_true('foreign_entries_hidden',(SELECT count(*)=0 FROM horizon_credit_entries WHERE journal_id='{journal}'));
SELECT pg_temp.horizon_rejects('foreign_tenant_insert_denied',$q$INSERT INTO horizon_credit_pools(tenant_id,owner_id,id,policy_sha256,budget_credits,expires_at) VALUES('{tenant}','{owner}','{uuid4()}',repeat('b',64),100,clock_timestamp()+interval '1 hour')$q$);
RESET ROLE;
SELECT set_config('skylee.tenant','{tenant}',true);
SELECT pg_temp.horizon_rejects('pool_trigger_preserves_policy_even_for_owner',$q$UPDATE horizon_credit_pools SET budget_credits=1000,spent_credits=61 WHERE id='{pool}'$q$);
SET ROLE skylee_app;
SELECT pg_temp.horizon_rejects('app_pool_write_rejected',$q$INSERT INTO horizon_credit_pools(tenant_id,owner_id,id,policy_sha256,budget_credits,expires_at) VALUES('{tenant}','{owner}','{uuid4()}',repeat('b',64),100,clock_timestamp()+interval '1 hour')$q$);
SELECT pg_temp.horizon_rejects('app_journal_write_rejected',$q${settlement(complete)}$q$);
SELECT pg_temp.horizon_rejects('app_entry_write_rejected',$q${entry(journal, amount=1, contribution=str(uuid4()))}$q$);
RESET ROLE;
SELECT 'SKYLEE_V6_DATABASE_CHECKS_PASSED:' || count(*) FROM horizon_checks;
ROLLBACK;
"""


@pytest.mark.skipif(not (ENGINE and DATA), reason="Explicit isolated single-user PostgreSQL engine required")
def test_actual_v6_migration_sql_parameters_rls_and_deferred_credit_conservation():
    database = os.getenv("SKYLEE_V31_SINGLE_USER_DATABASE", "skylee_test")
    assert re.fullmatch(r"[a-z][a-z0-9_]*_test", database)
    migration = (ROOT/"db/horizon_schema.sql").read_text()
    sql = migration+"\n"+migration+"\nSET search_path=skylee,public;\n"+statements()+"\n"+checks()
    run = subprocess.run([ENGINE, "--single", "-D", DATA, "-j", database], input=sql, text=True,
        capture_output=True, timeout=45, check=False)
    output = run.stdout+run.stderr
    if os.getenv("SKYLEE_V6_ENGINE_REPORT"):
        Path(os.environ["SKYLEE_V6_ENGINE_REPORT"]).write_text(output)
    assert run.returncode == 0 and not re.search(r"\b(?:ERROR|FATAL|PANIC):", output), output[-30000:]
    match = re.search(r"SKYLEE_V6_DATABASE_CHECKS_PASSED:(\d+)", output)
    assert match and int(match[1]) >= 40, output[-30000:]


@unittest.skipUnless(postgres_cases.ENABLED and importlib.util.find_spec("asyncpg"),
    "Requires explicit disposable PostgreSQL owner/app/worker test DSNs")
class RoyaltyPostgreSQLIntegration(unittest.IsolatedAsyncioTestCase):
    # Reuse only lifecycle/context helpers; do not inherit or recollect the seven
    # existing base integration tests.
    asyncSetUp = postgres_cases.PostgreSQLIntegration.asyncSetUp
    asyncTearDown = postgres_cases.PostgreSQLIntegration.asyncTearDown
    context = postgres_cases.PostgreSQLIntegration.context

    async def prepare_pool(self, *, budget=100):
        from skylee.sovereign.royalties import PoolPolicy
        async with self.admin.acquire() as db:
            await db.executemany("""INSERT INTO sovereign_consents(tenant_id,owner_id,scope,enabled)
                VALUES($1,$2,'shared_patterns',true) ON CONFLICT DO NOTHING""",
                [(self.tenant, self.owner), (self.tenant, self.other_owner)])
        policy = PoolPolicy(id=uuid4(), tenant_id=self.tenant, owner_id=self.owner,
            budget_credits=budget, max_award_credits=budget,
            expires_at=datetime.now(timezone.utc)+timedelta(hours=1), purpose="Synthetic noncash integration award")
        self.settings.royalty_policies = [policy]
        contributor = self.context(owner=self.other_owner)
        private = await contributor.store.create("integration.private_source", {"text": "Unshared synthetic private contributor text"})
        published = await contributor.publish(private, "shared_patterns", {
            "public_text": "Explicitly approved synthetic shared pattern", "title": "Integration contribution",
            "expires_at": (datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()})
        return policy, UUID(published["id"]), private

    async def attribution(self, contribution, *, outcome=None):
        from skylee.sovereign import royalties
        from skylee.sovereign.frontier_common import sha
        ctx = self.context(pool=self.worker)
        if outcome is None:
            outcome = await ctx.store.create("intelligence.analysis", {"answer": "Synthetic owner-reviewed outcome for finite credit qualification"})
        measurements = {"text": "Synthetic independently supplied finite game: empty coalition 0; approved contribution 1."}
        source = await ctx.store.create("integration.measurements", measurements)
        binding = {"source_id": str(source), "payload_sha256": sha(measurements), "pointer": "/text", "start": 0, "text": measurements["text"]}
        result = await royalties.perform(ctx, "royalty.value", {"outcome_id": str(outcome),
            "contribution_ids": [str(contribution)], "measurements": [
                {"coalition": [], "value": 0, "evidence": binding},
                {"coalition": [0], "value": 1, "evidence": binding}],
            "metric": "synthetic finite value", "evaluation_protocol": "Synthetic independent evaluation values approved solely for integration testing.",
            "owner_reviewed": True})
        return result, outcome

    async def award(self, policy, attribution, credits):
        from skylee.sovereign import royalties
        ctx = self.context(pool=self.worker)
        result = await royalties.perform(ctx, "royalty.settle", {"attribution_id": attribution["record_id"],
            "attribution_sha256": attribution["payload_sha256"], "pool_id": str(policy.id),
            "credits": credits, "owner_approved": True})
        self.assertEqual(len(ctx.pending_effects), 1)
        return ctx, result

    async def commit(self, ctx, result, *, fence=True):
        from skylee.db import scoped
        async with scoped(ctx.pool, ctx.tenant) as db:
            if fence:
                await ctx.fence(db)
            returned = await ctx.commit_effects(db, result)
        return returned

    async def journal_state(self, policy):
        async with self.admin.acquire() as db:
            pool = await db.fetchrow("SELECT budget_credits,spent_credits FROM horizon_credit_pools WHERE tenant_id=$1 AND owner_id=$2 AND id=$3", self.tenant, self.owner, policy.id)
            row = await db.fetchrow("""SELECT count(*) AS journals,coalesce(sum(credits),0)::bigint AS journal_credits
                FROM horizon_credit_settlements WHERE tenant_id=$1 AND owner_id=$2 AND pool_id=$3""", self.tenant, self.owner, policy.id)
            credits = await db.fetchval("""SELECT coalesce(sum(e.credits),0)::bigint FROM horizon_credit_entries e
                JOIN horizon_credit_settlements s ON (s.tenant_id,s.id)=(e.tenant_id,e.journal_id)
                WHERE s.tenant_id=$1 AND s.owner_id=$2 AND s.pool_id=$3""", self.tenant, self.owner, policy.id)
        return {"pool": dict(pool) if pool else None, "journals": row["journals"], "journal_credits": row["journal_credits"], "entry_credits": credits}

    async def test_actual_roles_encrypted_sources_and_noncash_conservation(self):
        from skylee.db import scoped
        from skylee.sovereign import royalties
        from skylee.sovereign.store import RecordUnavailable
        policy, contribution, private = await self.prepare_pool()
        attributed, _ = await self.attribution(contribution)
        ctx, result = await self.award(policy, attributed, 60)
        committed = await self.commit(ctx, result)
        self.assertEqual(committed["pool_spent_credits"], 60)
        self.assertEqual(await self.journal_state(policy), {"pool": {"budget_credits": 100, "spent_credits": 60}, "journals": 1, "journal_credits": 60, "entry_credits": 60})
        earned = await royalties.perform(self.context(owner=self.other_owner), "royalty.balance", {})
        self.assertEqual((earned["earned_credits"], earned["award_count"]), (60, 1))
        self.assertFalse(earned["redeemable_for_money"])
        self.assertEqual((await royalties.perform(self.context(), "royalty.balance", {}))["earned_credits"], 0)
        with self.assertRaises(RecordUnavailable):
            await self.context().store.get(private)
        async with self.admin.acquire() as db:
            raw = await db.fetchval("SELECT envelope FROM sovereign_records WHERE tenant_id=$1 AND id=$2", self.tenant, UUID(attributed["record_id"]))
            self.assertNotIn(b"Synthetic independently supplied", raw)
        async with scoped(self.app, self.other_tenant) as db:
            self.assertEqual(await db.fetchval("SELECT count(*) FROM horizon_credit_entries WHERE tenant_id=$1", self.tenant), 0)
        for query in ("UPDATE horizon_credit_entries SET credits=61 WHERE tenant_id=$1", "DELETE FROM horizon_credit_settlements WHERE tenant_id=$1"):
            with self.assertRaises(self.asyncpg.InsufficientPrivilegeError):
                async with scoped(self.worker, self.tenant) as db:
                    await db.execute(query, self.tenant)
        with self.assertRaises(self.asyncpg.InsufficientPrivilegeError):
            async with scoped(self.app, self.tenant) as db:
                await db.execute("UPDATE horizon_credit_pools SET spent_credits=61 WHERE tenant_id=$1", self.tenant)

    async def test_two_concurrent_sixty_credit_awards_have_one_winner_on_hundred_pool(self):
        policy, contribution, _ = await self.prepare_pool()
        first, _ = await self.attribution(contribution)
        second, _ = await self.attribution(contribution)
        awards = [await self.award(policy, attributed, 60) for attributed in (first, second)]
        barrier = asyncio.Barrier(2)
        async def attempt(ctx, result):
            await barrier.wait()
            return await self.commit(ctx, result)
        results = await asyncio.gather(*(attempt(ctx, result) for ctx, result in awards), return_exceptions=True)
        self.assertEqual(sum(isinstance(result, dict) for result in results), 1, results)
        denied = [result for result in results if isinstance(result, BaseException)]
        self.assertEqual(len(denied), 1)
        self.assertIsInstance(denied[0], ValueError)
        self.assertIn("budget exhausted", str(denied[0]).lower())
        self.assertEqual(await self.journal_state(policy), {"pool": {"budget_credits": 100, "spent_credits": 60}, "journals": 1, "journal_credits": 60, "entry_credits": 60})

    async def test_same_outcome_cannot_be_rewarded_again_in_another_pool(self):
        from skylee.sovereign.royalties import PoolPolicy
        policy, contribution, _ = await self.prepare_pool()
        first, outcome = await self.attribution(contribution)
        ctx, result = await self.award(policy, first, 60)
        await self.commit(ctx, result)
        other_policy = PoolPolicy.model_validate({**policy.model_dump(mode="json"), "id": str(uuid4())})
        self.settings.royalty_policies.append(other_policy)
        second, _ = await self.attribution(contribution, outcome=outcome)
        ctx, result = await self.award(other_policy, second, 20)
        with self.assertRaisesRegex(ValueError, "already has a committed"):
            await self.commit(ctx, result)
        self.assertEqual((await self.journal_state(policy))["pool"]["spent_credits"], 60)
        self.assertEqual(await self.journal_state(other_policy), {"pool": None, "journals": 0, "journal_credits": 0, "entry_credits": 0})

    async def test_contributor_withdrawal_after_preparation_denies_commit_and_preserves_balance(self):
        policy, contribution, _ = await self.prepare_pool()
        first, _ = await self.attribution(contribution)
        ctx, result = await self.award(policy, first, 40)
        await self.commit(ctx, result)
        second, _ = await self.attribution(contribution)
        pending_ctx, pending_result = await self.award(policy, second, 30)
        before = await self.journal_state(policy)
        async with self.admin.acquire() as db:
            await db.execute("UPDATE sovereign_contributions SET withdrawn_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2", self.tenant, contribution)
        # Exercise the settlement's own recheck, independently of the earlier
        # ServiceContext fence; production executes both barriers.
        with self.assertRaisesRegex(PermissionError, "Contributor authorization changed"):
            await self.commit(pending_ctx, pending_result, fence=False)
        self.assertEqual(await self.journal_state(policy), before)
