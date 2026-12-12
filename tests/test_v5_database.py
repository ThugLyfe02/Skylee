"""Actual PostgreSQL V5 DDL, parameter inference, RLS and irreversible ledgers.

The isolated single-user engine exercises database semantics; it does not claim
network-pool, concurrent-transaction, KMS or provider coverage.
"""
from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import subprocess
from uuid import uuid4

import pytest

ROOT=Path(__file__).resolve().parents[1]
ENGINE=os.getenv('SKYLEE_V31_SINGLE_USER_POSTGRES')
DATA=os.getenv('SKYLEE_V31_SINGLE_USER_DATA')


def statements():
    queries=[]
    for name in ('market_state.py','assurance_state.py','bounty.py','markets.py'):
        for node in ast.walk(ast.parse((ROOT/'backend/skylee/sovereign'/name).read_text())):
            if (isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute)
                    and node.func.attr in ('fetch','fetchrow','fetchval','execute') and node.args
                    and isinstance(node.args[0],ast.Constant) and isinstance(node.args[0].value,str)):
                query=node.args[0].value
                if '$' in query and query not in queries:queries.append(query)
    for table in ('discovery_markets','discovery_market_events','assurance_dp_budgets','assurance_dp_members','assurance_dp_releases','assurance_bounties'):
        assert any(table in query for query in queries),table
    return '\n'.join(f'PREPARE discovery_statement_{i} AS {query};' for i,query in enumerate(queries))


def checks():
    tenant,other,owner,other_owner=(str(uuid4()) for _ in range(4))
    rows=[str(uuid4()) for _ in range(12)]
    market,expired,retired,dataset,member,bounty=(str(uuid4()) for _ in range(6))
    values=','.join(f"('{tenant}','{rid}','{owner}','market.definition','\\x01',repeat('a',64))" for rid in rows)
    return f"""
BEGIN;
SET search_path=skylee,public;
CREATE TEMP TABLE discovery_checks(name text PRIMARY KEY);
CREATE FUNCTION pg_temp.check_true(label text,value boolean) RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN IF value IS NOT TRUE THEN RAISE EXCEPTION 'V5 assertion failed: %',label; END IF;
 INSERT INTO pg_temp.discovery_checks VALUES(label); END $$;
CREATE FUNCTION pg_temp.rejects(label text,statement text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE rejected boolean=false;
BEGIN BEGIN EXECUTE statement; EXCEPTION WHEN OTHERS THEN rejected=true; END;
 PERFORM pg_temp.check_true(label,rejected); END $$;
INSERT INTO tenants(id) VALUES('{tenant}'),('{other}');
INSERT INTO users(tenant_id,id) VALUES('{tenant}','{owner}'),('{tenant}','{other_owner}'),('{other}','{owner}');
INSERT INTO sovereign_consents(tenant_id,owner_id,scope,enabled,revision) VALUES('{tenant}','{owner}','memory',true,1);
INSERT INTO sovereign_records(tenant_id,id,owner_id,kind,envelope,content_hash) VALUES {values};
SELECT set_config('skylee.tenant','{tenant}',true);
SELECT pg_temp.check_true('market_no_app_insert',NOT has_table_privilege('skylee_app','discovery_markets','INSERT'));
SELECT pg_temp.check_true('market_no_worker_delete',NOT has_table_privilege('skylee_worker','discovery_markets','DELETE'));
SELECT pg_temp.check_true('market_receipts_append_only',NOT has_table_privilege('skylee_worker','discovery_market_events','UPDATE') AND NOT has_table_privilege('skylee_worker','discovery_market_events','DELETE'));
SELECT pg_temp.check_true('dp_spend_only',has_column_privilege('skylee_worker','assurance_dp_budgets','spent_micros','UPDATE') AND NOT has_column_privilege('skylee_worker','assurance_dp_budgets','budget_micros','UPDATE'));
SELECT pg_temp.check_true('dp_members_immutable',NOT has_table_privilege('skylee_worker','assurance_dp_members','UPDATE') AND NOT has_table_privilege('skylee_worker','assurance_dp_members','DELETE'));
SELECT pg_temp.check_true('dp_releases_immutable',NOT has_table_privilege('skylee_worker','assurance_dp_releases','UPDATE') AND NOT has_table_privilege('skylee_worker','assurance_dp_releases','DELETE'));
SELECT pg_temp.check_true('bounty_no_delete',NOT has_table_privilege('skylee_worker','assurance_bounties','DELETE'));
SET ROLE skylee_worker;
INSERT INTO discovery_markets(tenant_id,owner_id,id,record_id,latest_record_id,definition_sha256,consent_revision,closes_at,state_cipher,state_sha256)
 VALUES('{tenant}','{owner}','{market}','{rows[0]}','{rows[0]}',repeat('b',64),1,clock_timestamp()+interval '1 hour','\\x01',repeat('c',64));
INSERT INTO discovery_market_events(tenant_id,owner_id,market_id,revision,record_id,state_sha256,action)
 VALUES('{tenant}','{owner}','{market}',1,'{rows[0]}',repeat('c',64),'opened');
UPDATE discovery_markets SET revision=2,latest_record_id='{rows[1]}',state_cipher='\\x02',state_sha256=repeat('d',64) WHERE id='{market}';
SELECT pg_temp.check_true('market_revision_advanced',(SELECT revision=2 FROM discovery_markets WHERE id='{market}'));
SELECT pg_temp.rejects('market_revision_replay',$q$UPDATE discovery_markets SET revision=2,latest_record_id='{rows[2]}' WHERE id='{market}'$q$);
SELECT pg_temp.rejects('market_revision_skip',$q$UPDATE discovery_markets SET revision=4,latest_record_id='{rows[2]}' WHERE id='{market}'$q$);
SELECT pg_temp.rejects('market_fresh_receipt',$q$UPDATE discovery_markets SET revision=3 WHERE id='{market}'$q$);
SELECT pg_temp.rejects('market_early_resolution',$q$UPDATE discovery_markets SET revision=3,status='resolved',latest_record_id='{rows[2]}' WHERE id='{market}'$q$);
SELECT pg_temp.rejects('market_owner_fk',$q$INSERT INTO discovery_markets(tenant_id,owner_id,id,record_id,latest_record_id,definition_sha256,consent_revision,closes_at,state_cipher,state_sha256)
 VALUES('{tenant}','{other_owner}','{uuid4()}','{rows[0]}','{rows[0]}',repeat('b',64),1,clock_timestamp()+interval '1 hour','\\x01',repeat('c',64))$q$);
SELECT pg_temp.rejects('market_receipt_replay',$q$INSERT INTO discovery_market_events(tenant_id,owner_id,market_id,revision,record_id,state_sha256,action)
 VALUES('{tenant}','{owner}','{market}',1,'{rows[1]}',repeat('d',64),'traded')$q$);
INSERT INTO discovery_markets(tenant_id,owner_id,id,record_id,latest_record_id,definition_sha256,consent_revision,closes_at,state_cipher,state_sha256)
 VALUES('{tenant}','{owner}','{expired}','{rows[3]}','{rows[3]}',repeat('b',64),1,clock_timestamp()-interval '1 hour','\\x01',repeat('c',64));
SELECT pg_temp.rejects('market_late_trade',$q$UPDATE discovery_markets SET revision=2,latest_record_id='{rows[4]}' WHERE id='{expired}'$q$);
UPDATE discovery_markets SET revision=2,status='resolved',latest_record_id='{rows[4]}' WHERE id='{expired}';
SELECT pg_temp.check_true('market_resolved_after_close',(SELECT status='resolved' FROM discovery_markets WHERE id='{expired}'));
SELECT pg_temp.rejects('market_no_second_resolution',$q$UPDATE discovery_markets SET revision=3,status='resolved',latest_record_id='{rows[5]}' WHERE id='{expired}'$q$);
SELECT pg_temp.rejects('market_no_reopen',$q$UPDATE discovery_markets SET revision=3,status='open',latest_record_id='{rows[5]}' WHERE id='{expired}'$q$);
INSERT INTO assurance_dp_budgets(tenant_id,owner_id,dataset_id,binding_sha256,budget_micros) VALUES('{tenant}','{owner}','{dataset}',repeat('e',64),1000000);
INSERT INTO assurance_dp_members(tenant_id,owner_id,member_id,dataset_id) VALUES('{tenant}','{owner}','{member}','{dataset}');
UPDATE assurance_dp_budgets SET spent_micros=500000 WHERE dataset_id='{dataset}';
SELECT pg_temp.check_true('dp_charged',(SELECT spent_micros=500000 FROM assurance_dp_budgets WHERE dataset_id='{dataset}'));
SELECT pg_temp.rejects('dp_cannot_refund',$q$UPDATE assurance_dp_budgets SET spent_micros=400000 WHERE dataset_id='{dataset}'$q$);
SELECT pg_temp.rejects('dp_cannot_overspend',$q$UPDATE assurance_dp_budgets SET spent_micros=1000001 WHERE dataset_id='{dataset}'$q$);
SELECT pg_temp.rejects('dp_cannot_raise_budget',$q$UPDATE assurance_dp_budgets SET budget_micros=2000000 WHERE dataset_id='{dataset}'$q$);
SELECT pg_temp.rejects('dp_member_cannot_reenroll',$q$INSERT INTO assurance_dp_members(tenant_id,owner_id,member_id,dataset_id) VALUES('{tenant}','{owner}','{member}','{dataset}')$q$);
SELECT pg_temp.rejects('dp_orphan_owner',$q$INSERT INTO assurance_dp_budgets(tenant_id,owner_id,dataset_id,binding_sha256,budget_micros) VALUES('{tenant}','{uuid4()}','{uuid4()}',repeat('e',64),1000000)$q$);
INSERT INTO assurance_dp_releases(tenant_id,owner_id,dataset_id,query_sha256,epsilon_micros,record_id) VALUES('{tenant}','{owner}','{dataset}',repeat('f',64),500000,'{rows[6]}');
SELECT pg_temp.rejects('dp_duplicate_query',$q$INSERT INTO assurance_dp_releases(tenant_id,owner_id,dataset_id,query_sha256,epsilon_micros,record_id) VALUES('{tenant}','{owner}','{dataset}',repeat('f',64),500000,'{rows[7]}')$q$);
INSERT INTO assurance_bounties(tenant_id,owner_id,id,approval_id,provider_id,policy_sha256,request_sha256,request_cipher,receipt_key,max_amount_minor,currency,approval_expires_at,state)
 VALUES('{tenant}','{owner}','{bounty}','{rows[8]}','approved_provider',repeat('a',64),repeat('b',64),'\\x01',repeat('A',43)||'=',100,'USD',clock_timestamp()+interval '1 hour','unknown');
SELECT pg_temp.rejects('bounty_repeated_dispatch',$q$INSERT INTO assurance_bounties(tenant_id,owner_id,id,approval_id,provider_id,policy_sha256,request_sha256,request_cipher,receipt_key,max_amount_minor,currency,approval_expires_at,state)
 VALUES('{tenant}','{owner}','{uuid4()}','{rows[8]}','approved_provider',repeat('a',64),repeat('b',64),'\\x01',repeat('A',43)||'=',100,'USD',clock_timestamp()+interval '1 hour','unknown')$q$);
SELECT pg_temp.rejects('bounty_receipt_required',$q$UPDATE assurance_bounties SET state='accepted',receipt_sequence=1 WHERE id='{bounty}'$q$);
UPDATE assurance_bounties SET state='accepted',receipt_sequence=1,receipt_sha256=repeat('c',64),receipt_record_id='{rows[9]}',provider_receipt_id='receipt-1' WHERE id='{bounty}';
SELECT pg_temp.check_true('bounty_accepted',(SELECT state='accepted' AND receipt_sequence=1 FROM assurance_bounties WHERE id='{bounty}'));
SELECT pg_temp.rejects('bounty_cannot_regress_unknown',$q$UPDATE assurance_bounties SET state='unknown',receipt_sequence=2 WHERE id='{bounty}'$q$);
SELECT pg_temp.rejects('bounty_stale_sequence',$q$UPDATE assurance_bounties SET state='completed',receipt_sequence=1 WHERE id='{bounty}'$q$);
UPDATE assurance_bounties SET state='completed',receipt_sequence=2,receipt_sha256=repeat('d',64),receipt_record_id='{rows[10]}' WHERE id='{bounty}';
SELECT pg_temp.rejects('bounty_terminal',$q$UPDATE assurance_bounties SET state='rejected',receipt_sequence=3 WHERE id='{bounty}'$q$);
SELECT set_config('skylee.tenant','{other}',true);
SELECT pg_temp.check_true('market_other_tenant_hidden',(SELECT count(*)=0 FROM discovery_markets WHERE id='{market}'));
SELECT pg_temp.check_true('dp_other_tenant_hidden',(SELECT count(*)=0 FROM assurance_dp_budgets WHERE dataset_id='{dataset}'));
SELECT pg_temp.check_true('bounty_other_tenant_hidden',(SELECT count(*)=0 FROM assurance_bounties WHERE id='{bounty}'));
SELECT pg_temp.rejects('dp_wrong_tenant_insert',$q$INSERT INTO assurance_dp_budgets(tenant_id,owner_id,dataset_id,binding_sha256,budget_micros) VALUES('{tenant}','{owner}','{uuid4()}',repeat('e',64),1000000)$q$);
RESET ROLE;
SELECT set_config('skylee.tenant','{tenant}',true);
SELECT pg_temp.rejects('market_policy_trigger',$q$UPDATE discovery_markets SET definition_sha256=repeat('f',64),revision=3,latest_record_id='{rows[2]}' WHERE id='{market}'$q$);
SELECT pg_temp.rejects('dp_policy_trigger',$q$UPDATE assurance_dp_budgets SET binding_sha256=repeat('f',64) WHERE dataset_id='{dataset}'$q$);
UPDATE sovereign_consents SET revision=2,enabled=false WHERE tenant_id='{tenant}' AND owner_id='{owner}' AND scope='memory';
SELECT discovery_maintenance();
SELECT pg_temp.check_true('market_cipher_retired',(SELECT status='retired' AND state_cipher IS NULL AND revision=3 FROM discovery_markets WHERE id='{market}'));
SELECT pg_temp.check_true('resolved_cipher_retired',(SELECT status='retired' AND state_cipher IS NULL FROM discovery_markets WHERE id='{expired}'));
SELECT pg_temp.check_true('dp_budget_survives_withdrawal',(SELECT spent_micros=500000 FROM assurance_dp_budgets WHERE dataset_id='{dataset}'));
SELECT pg_temp.rejects('retired_market_terminal',$q$UPDATE discovery_markets SET status='open',revision=4,state_cipher='\\x01',latest_record_id='{rows[2]}' WHERE id='{market}'$q$);
SELECT 'SKYLEE_V5_DATABASE_CHECKS_PASSED:' || count(*) FROM discovery_checks;
ROLLBACK;
"""


@pytest.mark.skipif(not(ENGINE and DATA),reason='Explicit isolated single-user PostgreSQL engine required')
def test_actual_v5_sql_parameters_rls_budgets_receipts_and_market_transitions():
    database=os.getenv('SKYLEE_V31_SINGLE_USER_DATABASE','skylee_test')
    assert re.fullmatch(r'[a-z][a-z0-9_]*_test',database)
    migrations='\n'.join((ROOT/'db'/name).read_text() for name in ('assurance_schema.sql','discovery_schema.sql'))
    # Reapply both migrations to check idempotency against an existing schema.
    sql=migrations+'\n'+migrations+'\nSET search_path=skylee,public;\n'+statements()+'\n'+checks()
    run=subprocess.run([ENGINE,'--single','-D',DATA,'-j',database],input=sql,text=True,capture_output=True,timeout=45,check=False)
    output=run.stdout+run.stderr
    if os.getenv('SKYLEE_V5_ENGINE_REPORT'):Path(os.environ['SKYLEE_V5_ENGINE_REPORT']).write_text(output)
    assert run.returncode==0 and not re.search(r'\b(?:ERROR|FATAL|PANIC):',output),output[-30000:]
    match=re.search(r'SKYLEE_V5_DATABASE_CHECKS_PASSED:(\d+)',output)
    assert match and int(match[1])>=40,output[-30000:]
