"""Real PostgreSQL checks; single-user mode does not test network/concurrent I/O."""
from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import subprocess
from uuid import uuid4

import pytest

ROOT = Path(__file__).resolve().parents[1]
ENGINE = os.getenv('SKYLEE_V31_SINGLE_USER_POSTGRES')
DATA = os.getenv('SKYLEE_V31_SINGLE_USER_DATA')


def statements():
    queries = []
    for path in ('backend/skylee/sovereign/frontier_state.py', 'backend/skylee/sovereign/service.py'):
        for node in ast.walk(ast.parse((ROOT/path).read_text())):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ('fetch', 'fetchval', 'fetchrow', 'execute') and node.args
                    and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
                query = node.args[0].value
                if '$' in query and query not in queries:
                    queries.append(query)
    return '\n'.join(f'PREPARE frontier_statement_{i} AS {q};' for i, q in enumerate(queries))


def checks_sql():
    t, other, u, v = (str(uuid4()) for _ in range(4))
    records = [str(uuid4()) for _ in range(7)]
    vaults = [str(uuid4()) for _ in range(5)]
    claim, crypto_task, general_task = (str(uuid4()) for _ in range(3))
    values = ','.join(f"('{t}','{rid}','{u}','threshold.package','\\x01','{'a'*64}')" for rid in records)
    return f"""
BEGIN;
SET search_path=skylee,public;
CREATE TEMP TABLE frontier_checks(name text PRIMARY KEY);
CREATE FUNCTION pg_temp.check_true(name text, value boolean) RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN IF value IS NOT TRUE THEN RAISE EXCEPTION 'V4 database assertion failed: %',name; END IF;
 INSERT INTO pg_temp.frontier_checks VALUES(name); END $$;
INSERT INTO tenants(id) VALUES('{t}'),('{other}');
INSERT INTO users(tenant_id,id) VALUES('{t}','{u}'),('{t}','{v}'),('{other}','{u}');
INSERT INTO sovereign_consents(tenant_id,owner_id,scope,enabled,revision) VALUES('{t}','{u}','memory',true,1);
INSERT INTO sovereign_records(tenant_id,id,owner_id,kind,envelope,content_hash) VALUES {values};
SELECT set_config('skylee.tenant','{t}',true);
SELECT pg_temp.check_true('claims_insert_worker',has_table_privilege('skylee_worker','sovereign_crypto_claims','INSERT'));
SELECT pg_temp.check_true('claims_app_read_only',NOT has_table_privilege('skylee_app','sovereign_crypto_claims','INSERT'));
SELECT pg_temp.check_true('claims_no_worker_update',NOT has_table_privilege('skylee_worker','sovereign_crypto_claims','UPDATE'));
SELECT pg_temp.check_true('claims_no_worker_delete',NOT has_table_privilege('skylee_worker','sovereign_crypto_claims','DELETE'));
SELECT pg_temp.check_true('vault_no_delete',NOT has_table_privilege('skylee_worker','threshold_vaults','DELETE'));
SELECT pg_temp.check_true('crypto_lane_worker_only',has_function_privilege('skylee_worker','claim_job(text)','EXECUTE') AND NOT has_function_privilege('skylee_app','claim_job(text)','EXECUTE'));
SET ROLE skylee_worker;
INSERT INTO sovereign_crypto_claims(tenant_id,owner_id,namespace,nonce,digest,record_id)
 VALUES('{t}','{u}','exchange.cohort','{claim}','{'b'*64}','{records[0]}');
SELECT pg_temp.check_true('claim_visible_in_tenant',(SELECT count(*)=1 FROM sovereign_crypto_claims WHERE nonce='{claim}'));
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN INSERT INTO sovereign_crypto_claims(tenant_id,owner_id,namespace,nonce,digest,record_id)
 VALUES('{t}','{u}','exchange.cohort','{claim}','{'c'*64}','{records[0]}');
 EXCEPTION WHEN unique_violation THEN rejected=true; END;
 PERFORM pg_temp.check_true('claim_replay_rejected',rejected); END $$;
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN INSERT INTO sovereign_crypto_claims(tenant_id,owner_id,namespace,nonce,digest,record_id)
 VALUES('{t}','{v}','exchange.cohort','{claim}','{'b'*64}','{records[0]}');
 EXCEPTION WHEN foreign_key_violation THEN rejected=true; END;
 PERFORM pg_temp.check_true('claim_owner_fk',rejected); END $$;
SELECT set_config('skylee.tenant','{other}',true);
SELECT pg_temp.check_true('claim_other_tenant_hidden',(SELECT count(*)=0 FROM sovereign_crypto_claims WHERE nonce='{claim}'));
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN INSERT INTO sovereign_crypto_claims(tenant_id,owner_id,namespace,nonce,digest,record_id)
 VALUES('{t}','{u}','exchange.other','{claim}','{'b'*64}','{records[0]}');
 EXCEPTION WHEN insufficient_privilege THEN rejected=true; END;
 PERFORM pg_temp.check_true('claim_tenant_write_denied',rejected); END $$;
SELECT set_config('skylee.tenant','{t}',true);
INSERT INTO threshold_vaults(tenant_id,owner_id,id,record_id,package_sha256,consent_revision,not_before,expires_at,heartbeat_seconds,recovery_public_key,release_authority_key)
 SELECT '{t}','{u}','{vaults[0]}','{records[0]}','{'d'*64}',1,floor(extract(epoch FROM clock_timestamp()))::bigint+3600,floor(extract(epoch FROM clock_timestamp()))::bigint+7200,600,repeat('A',43)||'=',repeat('B',43)||'=';
UPDATE threshold_vaults SET not_before=not_before+1,revision=revision+1 WHERE id='{vaults[0]}' AND tenant_id='{t}' AND owner_id='{u}';
SELECT pg_temp.check_true('heartbeat_revision',(SELECT revision=2 FROM threshold_vaults WHERE id='{vaults[0]}'));
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN UPDATE threshold_vaults SET not_before=not_before-1,revision=revision+1 WHERE id='{vaults[0]}';
 EXCEPTION WHEN raise_exception THEN rejected=true; END;
 PERFORM pg_temp.check_true('heartbeat_cannot_shorten',rejected); END $$;
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN UPDATE threshold_vaults SET revision=revision+2 WHERE id='{vaults[0]}';
 EXCEPTION WHEN raise_exception THEN rejected=true; END;
 PERFORM pg_temp.check_true('revision_cannot_skip',rejected); END $$;
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN UPDATE threshold_vaults SET state='released',release_cipher='\\x01',revision=revision+1 WHERE id='{vaults[0]}';
 EXCEPTION WHEN raise_exception THEN rejected=true; END;
 PERFORM pg_temp.check_true('early_release_rejected',rejected); END $$;
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN UPDATE threshold_vaults SET package_sha256=repeat('e',64),revision=revision+1 WHERE id='{vaults[0]}';
 EXCEPTION WHEN insufficient_privilege THEN rejected=true; END;
 PERFORM pg_temp.check_true('binding_update_privilege_denied',rejected); END $$;
INSERT INTO threshold_vaults(tenant_id,owner_id,id,record_id,package_sha256,consent_revision,not_before,expires_at,heartbeat_seconds,recovery_public_key,release_authority_key)
 SELECT '{t}','{u}','{vaults[1]}','{records[1]}','{'d'*64}',1,floor(extract(epoch FROM clock_timestamp()))::bigint-60,floor(extract(epoch FROM clock_timestamp()))::bigint+3600,600,repeat('A',43)||'=',repeat('B',43)||'=';
UPDATE threshold_vaults SET state='released',release_cipher='\\x01',revision=revision+1 WHERE id='{vaults[1]}';
SELECT pg_temp.check_true('release_in_window',(SELECT state='released' AND revision=2 FROM threshold_vaults WHERE id='{vaults[1]}'));
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN UPDATE threshold_vaults SET state='armed',release_cipher=NULL,revision=revision+1 WHERE id='{vaults[1]}';
 EXCEPTION WHEN raise_exception THEN rejected=true; END;
 PERFORM pg_temp.check_true('terminal_cannot_rearm',rejected); END $$;
SELECT set_config('skylee.tenant','{other}',true);
SELECT pg_temp.check_true('vault_other_tenant_hidden',(SELECT count(*)=0 FROM threshold_vaults WHERE id='{vaults[0]}'));
SELECT set_config('skylee.tenant','{t}',true);
RESET ROLE;
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN UPDATE threshold_vaults SET package_sha256=repeat('e',64),revision=revision+1 WHERE id='{vaults[0]}';
 EXCEPTION WHEN raise_exception THEN rejected=true; END;
 PERFORM pg_temp.check_true('binding_trigger_defense',rejected); END $$;
INSERT INTO threshold_vaults(tenant_id,owner_id,id,record_id,package_sha256,consent_revision,not_before,expires_at,heartbeat_seconds,recovery_public_key,release_authority_key)
 SELECT '{t}','{u}','{vaults[2]}','{records[2]}','{'d'*64}',1,floor(extract(epoch FROM clock_timestamp()))::bigint-120,floor(extract(epoch FROM clock_timestamp()))::bigint-60,600,repeat('A',43)||'=',repeat('B',43)||'=';
SELECT frontier_maintenance();
SELECT pg_temp.check_true('expired_policy_retired',(SELECT state='expired' FROM threshold_vaults WHERE id='{vaults[2]}'));
UPDATE sovereign_consents SET revision=3 WHERE tenant_id='{t}' AND owner_id='{u}' AND scope='memory';
SELECT frontier_maintenance();
SELECT pg_temp.check_true('reenable_does_not_revive_policy',(SELECT state='cancelled' FROM threshold_vaults WHERE id='{vaults[0]}'));
INSERT INTO sovereign_tasks(tenant_id,id,owner_id,operation,payload_cipher,request_hash,idempotency_key,consent_snapshot)
 VALUES('{t}','{crypto_task}','{u}','exchange.evaluate','\\x01','{'f'*64}','{crypto_task}','{{}}'),
 ('{t}','{general_task}','{u}','proof.check','\\x01','{'f'*64}','{general_task}','{{}}');
INSERT INTO jobs(tenant_id,owner_id,kind,resource_id,available_at) VALUES('{t}','{u}','sovereign','{crypto_task}','1900-01-01'),('{t}','{u}','sovereign','{general_task}','1900-01-01');
SET ROLE skylee_worker;
SELECT pg_temp.check_true('general_lane_separation',(SELECT resource_id='{general_task}'::uuid FROM claim_job('general')));
SELECT pg_temp.check_true('crypto_lane_separation',(SELECT resource_id='{crypto_task}'::uuid FROM claim_job('crypto')));
RESET ROLE;
SELECT 'SKYLEE_V4_DATABASE_CHECKS_PASSED:' || count(*) FROM frontier_checks;
ROLLBACK;
"""


@pytest.mark.skipif(not (ENGINE and DATA), reason='Explicit isolated single-user PostgreSQL engine required')
def test_actual_v4_migration_parameter_types_rls_and_atomic_state():
    database = os.getenv('SKYLEE_V31_SINGLE_USER_DATABASE', 'skylee_test')
    assert re.fullmatch(r'[a-z][a-z0-9_]*_test', database), 'Refuse a non-test database'
    sql = (ROOT/'db/frontier_schema.sql').read_text() + '\nSET search_path=skylee,public;\n' + statements() + '\n' + checks_sql()
    completed = subprocess.run([ENGINE, '--single', '-D', DATA, '-j', database], input=sql,
                               text=True, capture_output=True, timeout=45, check=False)
    output = completed.stdout + completed.stderr
    destination = os.getenv('SKYLEE_V4_ENGINE_REPORT')
    if destination:
        Path(destination).write_text(output)
    assert completed.returncode == 0 and not re.search(r'\b(?:ERROR|FATAL|PANIC):', output), output[-24000:]
    match = re.search(r'SKYLEE_V4_DATABASE_CHECKS_PASSED:(\d+)', output)
    assert match and int(match[1]) >= 24, output[-24000:]
