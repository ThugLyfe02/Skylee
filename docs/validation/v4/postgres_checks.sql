SET search_path=skylee,public;
PREPARE frontier_statement_0 AS UPDATE sovereign_tasks SET state='cancelled',error_code='threshold_revision_superseded'
      WHERE tenant_id=$1 AND owner_id=$2 AND operation='threshold.release' AND state='queued'
      AND source_ids=ARRAY[$3]::uuid[] RETURNING id;
PREPARE frontier_statement_1 AS INSERT INTO sovereign_tasks(tenant_id,id,owner_id,operation,payload_cipher,request_hash,idempotency_key,consent_snapshot,source_ids)
      VALUES($1,$2,$3,'threshold.release',$4,$5,$6,$7,$8);
PREPARE frontier_statement_2 AS INSERT INTO jobs(tenant_id,owner_id,kind,resource_id,available_at) VALUES($1,$2,'sovereign',$3,$4);
PREPARE frontier_statement_3 AS SELECT * FROM threshold_vaults WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 FOR UPDATE;
PREPARE frontier_statement_4 AS UPDATE threshold_vaults SET state=$4,revision=$5,not_before=$6,release_cipher=$7
      WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND revision=$8 AND
      CASE WHEN $4='expired' THEN clock_timestamp()>=to_timestamp(expires_at)
           WHEN $4='cancelled' THEN true
           WHEN $4='armed' THEN clock_timestamp()<to_timestamp(threshold_vaults.not_before) AND clock_timestamp()<to_timestamp(expires_at)
           WHEN $4='released' THEN clock_timestamp()>=to_timestamp(threshold_vaults.not_before) AND clock_timestamp()<to_timestamp(expires_at)
           ELSE false END RETURNING revision;
PREPARE frontier_statement_5 AS SELECT record_id,consent_revision FROM threshold_vaults WHERE tenant_id=$1 AND owner_id=$2 AND id=$3;
PREPARE frontier_statement_6 AS UPDATE jobs SET status='done',error_code='threshold_revision_superseded' WHERE tenant_id=$1 AND owner_id=$2 AND resource_id=ANY($3::uuid[]) AND kind='sovereign' AND status='queued';
PREPARE frontier_statement_7 AS INSERT INTO sovereign_crypto_claims(tenant_id,owner_id,namespace,nonce,digest,record_id)
          VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING RETURNING nonce;
PREPARE frontier_statement_8 AS INSERT INTO threshold_vaults(tenant_id,owner_id,id,record_id,package_sha256,consent_revision,
          not_before,expires_at,heartbeat_seconds,recovery_public_key,release_authority_key)
          SELECT $1,$2,$3,$4,$5,$6,$7::bigint,$8::bigint,$9,$10,$11
          WHERE to_timestamp($7::bigint)>clock_timestamp() AND to_timestamp($8::bigint)>clock_timestamp() RETURNING id;
PREPARE frontier_statement_9 AS SELECT * FROM threshold_vaults WHERE tenant_id=$1 AND owner_id=$2 AND id=$3;
PREPARE frontier_statement_10 AS SELECT * FROM threshold_vaults WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 FOR SHARE;
PREPARE frontier_statement_11 AS SELECT pg_advisory_xact_lock(hashtextextended($1,0));
PREPARE frontier_statement_12 AS SELECT id,request_hash,state FROM sovereign_tasks WHERE tenant_id=$1 AND owner_id=$2 AND idempotency_key=$3;
PREPARE frontier_statement_13 AS SELECT count(*) FROM sovereign_tasks WHERE tenant_id=$1 AND owner_id=$2 AND state IN ('queued','running');
PREPARE frontier_statement_14 AS INSERT INTO sovereign_tasks(tenant_id,id,owner_id,operation,payload_cipher,request_hash,idempotency_key,consent_snapshot)
          VALUES($1,$2,$3,$4,$5,$6,$7,$8);
PREPARE frontier_statement_15 AS INSERT INTO jobs(tenant_id,owner_id,kind,resource_id) VALUES($1,$2,'sovereign',$3);
PREPARE frontier_statement_16 AS SELECT * FROM sovereign_tasks WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 FOR UPDATE;
PREPARE frontier_statement_17 AS UPDATE sovereign_records SET state='revoked',envelope=NULL,revoked_at=now() WHERE tenant_id=$1 AND task_id=$2 AND state='staged';
PREPARE frontier_statement_18 AS UPDATE sovereign_tasks SET state='running',generation=$3,error_code=NULL WHERE tenant_id=$1 AND id=$2;
PREPARE frontier_statement_19 AS UPDATE jobs SET diagnostic=diagnostic - 'analysis' WHERE id=$1 AND lease_token=$2 AND status='running';
PREPARE frontier_statement_20 AS SELECT * FROM sovereign_tasks WHERE tenant_id=$1 AND owner_id=$2 AND id=$3;
PREPARE frontier_statement_21 AS SELECT diagnostic FROM jobs WHERE tenant_id=$1 AND owner_id=$2 AND kind='sovereign' AND resource_id=$3;
PREPARE frontier_statement_22 AS UPDATE sovereign_records SET state='active' WHERE tenant_id=$1 AND owner_id=$2 AND task_id=$3 AND generation=$4 AND state='staged';
PREPARE frontier_statement_23 AS UPDATE sovereign_tasks SET state='complete',result_cipher=$4,finished_at=now(),consent_snapshot=$5,shared_sources=$6,source_ids=$7 WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND generation=$8 AND state='running' AND ($9::timestamptz IS NULL OR clock_timestamp()<$9) RETURNING id;
PREPARE frontier_statement_24 AS INSERT INTO sovereign_tasks(tenant_id,id,owner_id,operation,payload_cipher,request_hash,idempotency_key,consent_snapshot,source_ids)
                  VALUES($1,$2,$3,'research.run_schedule',$4,$5,$6,$7,$8);
PREPARE frontier_statement_25 AS UPDATE sovereign_records SET state='revoked',envelope=NULL,revoked_at=now() WHERE tenant_id=$1 AND task_id=$2 AND generation=$3 AND state='staged';
PREPARE frontier_statement_26 AS UPDATE sovereign_tasks SET state=$4,error_code=$5 WHERE tenant_id=$1 AND id=$2 AND generation=$3 AND state='running';
PREPARE frontier_statement_27 AS UPDATE jobs SET diagnostic=diagnostic || $4::jsonb WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND status='running';

BEGIN;
SET search_path=skylee,public;
CREATE TEMP TABLE frontier_checks(name text PRIMARY KEY);
CREATE FUNCTION pg_temp.check_true(name text, value boolean) RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN IF value IS NOT TRUE THEN RAISE EXCEPTION 'V4 database assertion failed: %',name; END IF;
 INSERT INTO pg_temp.frontier_checks VALUES(name); END $$;
INSERT INTO tenants(id) VALUES('8795b782-1ee9-4499-92bf-727eba0239db'),('90921473-9159-4232-ab5a-d8fb00c6b477');
INSERT INTO users(tenant_id,id) VALUES('8795b782-1ee9-4499-92bf-727eba0239db','0066cf44-b50d-4e73-af2f-8075d4488a1f'),('8795b782-1ee9-4499-92bf-727eba0239db','7aec9f9b-c653-410f-8550-1983045483c7'),('90921473-9159-4232-ab5a-d8fb00c6b477','0066cf44-b50d-4e73-af2f-8075d4488a1f');
INSERT INTO sovereign_consents(tenant_id,owner_id,scope,enabled,revision) VALUES('8795b782-1ee9-4499-92bf-727eba0239db','0066cf44-b50d-4e73-af2f-8075d4488a1f','memory',true,1);
INSERT INTO sovereign_records(tenant_id,id,owner_id,kind,envelope,content_hash) VALUES ('8795b782-1ee9-4499-92bf-727eba0239db','bb259143-68ea-416f-adec-6b2cdfb6ed02','0066cf44-b50d-4e73-af2f-8075d4488a1f','threshold.package','\x01','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),('8795b782-1ee9-4499-92bf-727eba0239db','90617365-eb90-47d1-aaf4-b9e15a9a2f6b','0066cf44-b50d-4e73-af2f-8075d4488a1f','threshold.package','\x01','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),('8795b782-1ee9-4499-92bf-727eba0239db','51e5b3fe-a804-4b73-a228-bd4231cd4598','0066cf44-b50d-4e73-af2f-8075d4488a1f','threshold.package','\x01','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),('8795b782-1ee9-4499-92bf-727eba0239db','c7658aab-d7cf-45d7-9d5f-8873e625c6f4','0066cf44-b50d-4e73-af2f-8075d4488a1f','threshold.package','\x01','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),('8795b782-1ee9-4499-92bf-727eba0239db','8bb6927b-b09b-49d0-bdcd-eae616710f3c','0066cf44-b50d-4e73-af2f-8075d4488a1f','threshold.package','\x01','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),('8795b782-1ee9-4499-92bf-727eba0239db','5c0edd4e-cd00-452a-8b18-57664d2df9e4','0066cf44-b50d-4e73-af2f-8075d4488a1f','threshold.package','\x01','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),('8795b782-1ee9-4499-92bf-727eba0239db','1b302872-ab7c-45fb-8866-a4ca37bff31b','0066cf44-b50d-4e73-af2f-8075d4488a1f','threshold.package','\x01','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
SELECT set_config('skylee.tenant','8795b782-1ee9-4499-92bf-727eba0239db',true);
SELECT pg_temp.check_true('claims_insert_worker',has_table_privilege('skylee_worker','sovereign_crypto_claims','INSERT'));
SELECT pg_temp.check_true('claims_app_read_only',NOT has_table_privilege('skylee_app','sovereign_crypto_claims','INSERT'));
SELECT pg_temp.check_true('claims_no_worker_update',NOT has_table_privilege('skylee_worker','sovereign_crypto_claims','UPDATE'));
SELECT pg_temp.check_true('claims_no_worker_delete',NOT has_table_privilege('skylee_worker','sovereign_crypto_claims','DELETE'));
SELECT pg_temp.check_true('vault_no_delete',NOT has_table_privilege('skylee_worker','threshold_vaults','DELETE'));
SELECT pg_temp.check_true('crypto_lane_worker_only',has_function_privilege('skylee_worker','claim_job(text)','EXECUTE') AND NOT has_function_privilege('skylee_app','claim_job(text)','EXECUTE'));
SET ROLE skylee_worker;
INSERT INTO sovereign_crypto_claims(tenant_id,owner_id,namespace,nonce,digest,record_id)
 VALUES('8795b782-1ee9-4499-92bf-727eba0239db','0066cf44-b50d-4e73-af2f-8075d4488a1f','exchange.cohort','c9706255-2c49-4f72-a5b9-fbb6ccfd74db','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','bb259143-68ea-416f-adec-6b2cdfb6ed02');
SELECT pg_temp.check_true('claim_visible_in_tenant',(SELECT count(*)=1 FROM sovereign_crypto_claims WHERE nonce='c9706255-2c49-4f72-a5b9-fbb6ccfd74db'));
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN INSERT INTO sovereign_crypto_claims(tenant_id,owner_id,namespace,nonce,digest,record_id)
 VALUES('8795b782-1ee9-4499-92bf-727eba0239db','0066cf44-b50d-4e73-af2f-8075d4488a1f','exchange.cohort','c9706255-2c49-4f72-a5b9-fbb6ccfd74db','cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc','bb259143-68ea-416f-adec-6b2cdfb6ed02');
 EXCEPTION WHEN unique_violation THEN rejected=true; END;
 PERFORM pg_temp.check_true('claim_replay_rejected',rejected); END $$;
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN INSERT INTO sovereign_crypto_claims(tenant_id,owner_id,namespace,nonce,digest,record_id)
 VALUES('8795b782-1ee9-4499-92bf-727eba0239db','7aec9f9b-c653-410f-8550-1983045483c7','exchange.cohort','c9706255-2c49-4f72-a5b9-fbb6ccfd74db','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','bb259143-68ea-416f-adec-6b2cdfb6ed02');
 EXCEPTION WHEN foreign_key_violation THEN rejected=true; END;
 PERFORM pg_temp.check_true('claim_owner_fk',rejected); END $$;
SELECT set_config('skylee.tenant','90921473-9159-4232-ab5a-d8fb00c6b477',true);
SELECT pg_temp.check_true('claim_other_tenant_hidden',(SELECT count(*)=0 FROM sovereign_crypto_claims WHERE nonce='c9706255-2c49-4f72-a5b9-fbb6ccfd74db'));
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN INSERT INTO sovereign_crypto_claims(tenant_id,owner_id,namespace,nonce,digest,record_id)
 VALUES('8795b782-1ee9-4499-92bf-727eba0239db','0066cf44-b50d-4e73-af2f-8075d4488a1f','exchange.other','c9706255-2c49-4f72-a5b9-fbb6ccfd74db','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','bb259143-68ea-416f-adec-6b2cdfb6ed02');
 EXCEPTION WHEN insufficient_privilege THEN rejected=true; END;
 PERFORM pg_temp.check_true('claim_tenant_write_denied',rejected); END $$;
SELECT set_config('skylee.tenant','8795b782-1ee9-4499-92bf-727eba0239db',true);
INSERT INTO threshold_vaults(tenant_id,owner_id,id,record_id,package_sha256,consent_revision,not_before,expires_at,heartbeat_seconds,recovery_public_key,release_authority_key)
 SELECT '8795b782-1ee9-4499-92bf-727eba0239db','0066cf44-b50d-4e73-af2f-8075d4488a1f','6bc3aab8-7318-48a4-83b7-26cf3e72466d','bb259143-68ea-416f-adec-6b2cdfb6ed02','dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',1,floor(extract(epoch FROM clock_timestamp()))::bigint+3600,floor(extract(epoch FROM clock_timestamp()))::bigint+7200,600,repeat('A',43)||'=',repeat('B',43)||'=';
UPDATE threshold_vaults SET not_before=not_before+1,revision=revision+1 WHERE id='6bc3aab8-7318-48a4-83b7-26cf3e72466d' AND tenant_id='8795b782-1ee9-4499-92bf-727eba0239db' AND owner_id='0066cf44-b50d-4e73-af2f-8075d4488a1f';
SELECT pg_temp.check_true('heartbeat_revision',(SELECT revision=2 FROM threshold_vaults WHERE id='6bc3aab8-7318-48a4-83b7-26cf3e72466d'));
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN UPDATE threshold_vaults SET not_before=not_before-1,revision=revision+1 WHERE id='6bc3aab8-7318-48a4-83b7-26cf3e72466d';
 EXCEPTION WHEN raise_exception THEN rejected=true; END;
 PERFORM pg_temp.check_true('heartbeat_cannot_shorten',rejected); END $$;
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN UPDATE threshold_vaults SET revision=revision+2 WHERE id='6bc3aab8-7318-48a4-83b7-26cf3e72466d';
 EXCEPTION WHEN raise_exception THEN rejected=true; END;
 PERFORM pg_temp.check_true('revision_cannot_skip',rejected); END $$;
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN UPDATE threshold_vaults SET state='released',release_cipher='\x01',revision=revision+1 WHERE id='6bc3aab8-7318-48a4-83b7-26cf3e72466d';
 EXCEPTION WHEN raise_exception THEN rejected=true; END;
 PERFORM pg_temp.check_true('early_release_rejected',rejected); END $$;
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN UPDATE threshold_vaults SET package_sha256=repeat('e',64),revision=revision+1 WHERE id='6bc3aab8-7318-48a4-83b7-26cf3e72466d';
 EXCEPTION WHEN insufficient_privilege THEN rejected=true; END;
 PERFORM pg_temp.check_true('binding_update_privilege_denied',rejected); END $$;
INSERT INTO threshold_vaults(tenant_id,owner_id,id,record_id,package_sha256,consent_revision,not_before,expires_at,heartbeat_seconds,recovery_public_key,release_authority_key)
 SELECT '8795b782-1ee9-4499-92bf-727eba0239db','0066cf44-b50d-4e73-af2f-8075d4488a1f','93b81cc6-b0c0-4c1a-9bd2-d7a19d093382','90617365-eb90-47d1-aaf4-b9e15a9a2f6b','dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',1,floor(extract(epoch FROM clock_timestamp()))::bigint-60,floor(extract(epoch FROM clock_timestamp()))::bigint+3600,600,repeat('A',43)||'=',repeat('B',43)||'=';
UPDATE threshold_vaults SET state='released',release_cipher='\x01',revision=revision+1 WHERE id='93b81cc6-b0c0-4c1a-9bd2-d7a19d093382';
SELECT pg_temp.check_true('release_in_window',(SELECT state='released' AND revision=2 FROM threshold_vaults WHERE id='93b81cc6-b0c0-4c1a-9bd2-d7a19d093382'));
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN UPDATE threshold_vaults SET state='armed',release_cipher=NULL,revision=revision+1 WHERE id='93b81cc6-b0c0-4c1a-9bd2-d7a19d093382';
 EXCEPTION WHEN raise_exception THEN rejected=true; END;
 PERFORM pg_temp.check_true('terminal_cannot_rearm',rejected); END $$;
SELECT set_config('skylee.tenant','90921473-9159-4232-ab5a-d8fb00c6b477',true);
SELECT pg_temp.check_true('vault_other_tenant_hidden',(SELECT count(*)=0 FROM threshold_vaults WHERE id='6bc3aab8-7318-48a4-83b7-26cf3e72466d'));
SELECT set_config('skylee.tenant','8795b782-1ee9-4499-92bf-727eba0239db',true);
RESET ROLE;
DO $$ DECLARE rejected boolean=false; BEGIN
 BEGIN UPDATE threshold_vaults SET package_sha256=repeat('e',64),revision=revision+1 WHERE id='6bc3aab8-7318-48a4-83b7-26cf3e72466d';
 EXCEPTION WHEN raise_exception THEN rejected=true; END;
 PERFORM pg_temp.check_true('binding_trigger_defense',rejected); END $$;
INSERT INTO threshold_vaults(tenant_id,owner_id,id,record_id,package_sha256,consent_revision,not_before,expires_at,heartbeat_seconds,recovery_public_key,release_authority_key)
 SELECT '8795b782-1ee9-4499-92bf-727eba0239db','0066cf44-b50d-4e73-af2f-8075d4488a1f','59b83520-c231-4ceb-9938-d6af356e44b7','51e5b3fe-a804-4b73-a228-bd4231cd4598','dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',1,floor(extract(epoch FROM clock_timestamp()))::bigint-120,floor(extract(epoch FROM clock_timestamp()))::bigint-60,600,repeat('A',43)||'=',repeat('B',43)||'=';
SELECT frontier_maintenance();
SELECT pg_temp.check_true('expired_policy_retired',(SELECT state='expired' FROM threshold_vaults WHERE id='59b83520-c231-4ceb-9938-d6af356e44b7'));
UPDATE sovereign_consents SET revision=3 WHERE tenant_id='8795b782-1ee9-4499-92bf-727eba0239db' AND owner_id='0066cf44-b50d-4e73-af2f-8075d4488a1f' AND scope='memory';
SELECT frontier_maintenance();
SELECT pg_temp.check_true('reenable_does_not_revive_policy',(SELECT state='cancelled' FROM threshold_vaults WHERE id='6bc3aab8-7318-48a4-83b7-26cf3e72466d'));
INSERT INTO sovereign_tasks(tenant_id,id,owner_id,operation,payload_cipher,request_hash,idempotency_key,consent_snapshot)
 VALUES('8795b782-1ee9-4499-92bf-727eba0239db','a157e8ab-93fa-4096-b13f-3707f7a8e496','0066cf44-b50d-4e73-af2f-8075d4488a1f','exchange.evaluate','\x01','ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff','a157e8ab-93fa-4096-b13f-3707f7a8e496','{}'),
 ('8795b782-1ee9-4499-92bf-727eba0239db','3c2746a6-2e3e-4e57-94e7-dea77cfb1e45','0066cf44-b50d-4e73-af2f-8075d4488a1f','proof.check','\x01','ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff','3c2746a6-2e3e-4e57-94e7-dea77cfb1e45','{}');
INSERT INTO jobs(tenant_id,owner_id,kind,resource_id,available_at) VALUES('8795b782-1ee9-4499-92bf-727eba0239db','0066cf44-b50d-4e73-af2f-8075d4488a1f','sovereign','a157e8ab-93fa-4096-b13f-3707f7a8e496','1900-01-01'),('8795b782-1ee9-4499-92bf-727eba0239db','0066cf44-b50d-4e73-af2f-8075d4488a1f','sovereign','3c2746a6-2e3e-4e57-94e7-dea77cfb1e45','1900-01-01');
SET ROLE skylee_worker;
SELECT pg_temp.check_true('general_lane_separation',(SELECT resource_id='3c2746a6-2e3e-4e57-94e7-dea77cfb1e45'::uuid FROM claim_job('general')));
SELECT pg_temp.check_true('crypto_lane_separation',(SELECT resource_id='a157e8ab-93fa-4096-b13f-3707f7a8e496'::uuid FROM claim_job('crypto')));
RESET ROLE;
SELECT 'SKYLEE_V4_DATABASE_CHECKS_PASSED:' || count(*) FROM frontier_checks;
ROLLBACK;
