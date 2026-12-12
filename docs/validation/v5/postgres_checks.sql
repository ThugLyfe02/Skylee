SET search_path=skylee,public;
PREPARE discovery_statement_0 AS SELECT * FROM discovery_markets WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 FOR UPDATE;
PREPARE discovery_statement_1 AS UPDATE discovery_markets SET revision=$4,status=$5,state_cipher=$6,state_sha256=$7,latest_record_id=$8
      WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND revision=$9 AND
       CASE WHEN $5='open' THEN clock_timestamp()<closes_at ELSE clock_timestamp()>=closes_at END RETURNING revision;
PREPARE discovery_statement_2 AS INSERT INTO discovery_market_events(tenant_id,owner_id,market_id,revision,record_id,state_sha256,action) VALUES($1,$2,$3,$4,$5,$6,$7);
PREPARE discovery_statement_3 AS SELECT * FROM discovery_markets WHERE tenant_id=$1 AND owner_id=$2 AND id=$3;
PREPARE discovery_statement_4 AS INSERT INTO discovery_markets(tenant_id,owner_id,id,record_id,latest_record_id,definition_sha256,
          consent_revision,closes_at,state_cipher,state_sha256)
          SELECT $1,$2,$3,$4,$4,$5,$6,$7,$8,$9 WHERE $7::timestamptz>clock_timestamp() RETURNING id;
PREPARE discovery_statement_5 AS INSERT INTO discovery_market_events(tenant_id,owner_id,market_id,revision,record_id,state_sha256,action) VALUES($1,$2,$3,1,$4,$5,'opened');
PREPARE discovery_statement_6 AS INSERT INTO sovereign_records
      (tenant_id,id,owner_id,kind,envelope,content_hash,parents,shared_parents,consent_scopes,task_id,generation,state)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12);
PREPARE discovery_statement_7 AS INSERT INTO assurance_dp_budgets(tenant_id,owner_id,dataset_id,binding_sha256,budget_micros)
      VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING;
PREPARE discovery_statement_8 AS SELECT * FROM assurance_dp_budgets
      WHERE tenant_id=$1 AND owner_id=$2 AND dataset_id=$3 FOR UPDATE;
PREPARE discovery_statement_9 AS INSERT INTO assurance_dp_members(tenant_id,owner_id,member_id,dataset_id)
      SELECT $1,$2,member_id,$4 FROM unnest($3::uuid[]) AS member_id ORDER BY member_id
      ON CONFLICT DO NOTHING;
PREPARE discovery_statement_10 AS SELECT count(*) FROM assurance_dp_members
      WHERE tenant_id=$1 AND owner_id=$2 AND member_id=ANY($3::uuid[]) AND dataset_id=$4;
PREPARE discovery_statement_11 AS SELECT record_id FROM assurance_dp_releases
      WHERE tenant_id=$1 AND owner_id=$2 AND dataset_id=$3 AND query_sha256=$4;
PREPARE discovery_statement_12 AS UPDATE assurance_dp_budgets SET spent_micros=spent_micros+$4
      WHERE tenant_id=$1 AND owner_id=$2 AND dataset_id=$3 AND spent_micros+$4<=budget_micros
      RETURNING spent_micros;
PREPARE discovery_statement_13 AS INSERT INTO assurance_dp_releases(tenant_id,owner_id,dataset_id,query_sha256,epsilon_micros,record_id)
      VALUES($1,$2,$3,$4,$5,$6);
PREPARE discovery_statement_14 AS UPDATE assurance_bounties SET state=$4,receipt_sequence=$5,receipt_sha256=$6,
      receipt_record_id=$7,provider_receipt_id=$8,updated_at=clock_timestamp()
      WHERE tenant_id=$1 AND owner_id=$2 AND id=$3;
PREPARE discovery_statement_15 AS SELECT envelope FROM sovereign_records
          WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND state='active' FOR SHARE;
PREPARE discovery_statement_16 AS INSERT INTO assurance_bounties
          (tenant_id,owner_id,id,approval_id,provider_id,policy_sha256,request_sha256,request_cipher,
           receipt_key,max_amount_minor,currency,approval_expires_at,state)
          SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'unknown'
          WHERE clock_timestamp()<$12::timestamptz ON CONFLICT DO NOTHING RETURNING id;
PREPARE discovery_statement_17 AS SELECT request_sha256,state FROM assurance_bounties
          WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 FOR SHARE;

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
INSERT INTO tenants(id) VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c'),('61eee5c3-6e82-4a04-b739-9f18058a0fc0');
INSERT INTO users(tenant_id,id) VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71'),('ed31a7ca-18cc-4dae-b431-cc6f8375156c','1fcb6e8c-5f8e-46c0-8edd-10c2dde2240e'),('61eee5c3-6e82-4a04-b739-9f18058a0fc0','6ad96222-8b35-4f9b-b58b-75ed71cc7a71');
INSERT INTO sovereign_consents(tenant_id,owner_id,scope,enabled,revision) VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','memory',true,1);
INSERT INTO sovereign_records(tenant_id,id,owner_id,kind,envelope,content_hash) VALUES ('ed31a7ca-18cc-4dae-b431-cc6f8375156c','209e1e38-0edf-40e3-835b-f63541ec1154','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','market.definition','\x01',repeat('a',64)),('ed31a7ca-18cc-4dae-b431-cc6f8375156c','8f752886-d056-4677-8e51-fa03a7684214','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','market.definition','\x01',repeat('a',64)),('ed31a7ca-18cc-4dae-b431-cc6f8375156c','0b007af2-39bc-4b1e-b4c6-c75023c1206c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','market.definition','\x01',repeat('a',64)),('ed31a7ca-18cc-4dae-b431-cc6f8375156c','1f0522ea-87d9-486d-a69f-49bdb52bd8e8','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','market.definition','\x01',repeat('a',64)),('ed31a7ca-18cc-4dae-b431-cc6f8375156c','33489c44-5c44-40e7-be2c-a99cdf5d6e53','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','market.definition','\x01',repeat('a',64)),('ed31a7ca-18cc-4dae-b431-cc6f8375156c','ef947567-441c-45ed-9b81-b5489f30e23a','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','market.definition','\x01',repeat('a',64)),('ed31a7ca-18cc-4dae-b431-cc6f8375156c','00ea52c7-ac77-4ccc-bfac-fde4b3604786','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','market.definition','\x01',repeat('a',64)),('ed31a7ca-18cc-4dae-b431-cc6f8375156c','73c715f3-88f8-4867-a7d4-0f9b154c57bd','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','market.definition','\x01',repeat('a',64)),('ed31a7ca-18cc-4dae-b431-cc6f8375156c','7cffa1e4-afb1-4cbd-b2d3-6e43a0b2e3b6','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','market.definition','\x01',repeat('a',64)),('ed31a7ca-18cc-4dae-b431-cc6f8375156c','60b934ea-ba09-45eb-bf0a-0825e159eccf','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','market.definition','\x01',repeat('a',64)),('ed31a7ca-18cc-4dae-b431-cc6f8375156c','3001f5ee-6c24-429e-a804-f5c283584ccc','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','market.definition','\x01',repeat('a',64)),('ed31a7ca-18cc-4dae-b431-cc6f8375156c','69773aee-f68b-495d-af6d-daf41be3e1a3','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','market.definition','\x01',repeat('a',64));
SELECT set_config('skylee.tenant','ed31a7ca-18cc-4dae-b431-cc6f8375156c',true);
SELECT pg_temp.check_true('market_no_app_insert',NOT has_table_privilege('skylee_app','discovery_markets','INSERT'));
SELECT pg_temp.check_true('market_no_worker_delete',NOT has_table_privilege('skylee_worker','discovery_markets','DELETE'));
SELECT pg_temp.check_true('market_receipts_append_only',NOT has_table_privilege('skylee_worker','discovery_market_events','UPDATE') AND NOT has_table_privilege('skylee_worker','discovery_market_events','DELETE'));
SELECT pg_temp.check_true('dp_spend_only',has_column_privilege('skylee_worker','assurance_dp_budgets','spent_micros','UPDATE') AND NOT has_column_privilege('skylee_worker','assurance_dp_budgets','budget_micros','UPDATE'));
SELECT pg_temp.check_true('dp_members_immutable',NOT has_table_privilege('skylee_worker','assurance_dp_members','UPDATE') AND NOT has_table_privilege('skylee_worker','assurance_dp_members','DELETE'));
SELECT pg_temp.check_true('dp_releases_immutable',NOT has_table_privilege('skylee_worker','assurance_dp_releases','UPDATE') AND NOT has_table_privilege('skylee_worker','assurance_dp_releases','DELETE'));
SELECT pg_temp.check_true('bounty_no_delete',NOT has_table_privilege('skylee_worker','assurance_bounties','DELETE'));
SET ROLE skylee_worker;
INSERT INTO discovery_markets(tenant_id,owner_id,id,record_id,latest_record_id,definition_sha256,consent_revision,closes_at,state_cipher,state_sha256)
 VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','61089abf-aa3c-475e-bc6f-9ab457af1ab9','209e1e38-0edf-40e3-835b-f63541ec1154','209e1e38-0edf-40e3-835b-f63541ec1154',repeat('b',64),1,clock_timestamp()+interval '1 hour','\x01',repeat('c',64));
INSERT INTO discovery_market_events(tenant_id,owner_id,market_id,revision,record_id,state_sha256,action)
 VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','61089abf-aa3c-475e-bc6f-9ab457af1ab9',1,'209e1e38-0edf-40e3-835b-f63541ec1154',repeat('c',64),'opened');
UPDATE discovery_markets SET revision=2,latest_record_id='8f752886-d056-4677-8e51-fa03a7684214',state_cipher='\x02',state_sha256=repeat('d',64) WHERE id='61089abf-aa3c-475e-bc6f-9ab457af1ab9';
SELECT pg_temp.check_true('market_revision_advanced',(SELECT revision=2 FROM discovery_markets WHERE id='61089abf-aa3c-475e-bc6f-9ab457af1ab9'));
SELECT pg_temp.rejects('market_revision_replay',$q$UPDATE discovery_markets SET revision=2,latest_record_id='0b007af2-39bc-4b1e-b4c6-c75023c1206c' WHERE id='61089abf-aa3c-475e-bc6f-9ab457af1ab9'$q$);
SELECT pg_temp.rejects('market_revision_skip',$q$UPDATE discovery_markets SET revision=4,latest_record_id='0b007af2-39bc-4b1e-b4c6-c75023c1206c' WHERE id='61089abf-aa3c-475e-bc6f-9ab457af1ab9'$q$);
SELECT pg_temp.rejects('market_fresh_receipt',$q$UPDATE discovery_markets SET revision=3 WHERE id='61089abf-aa3c-475e-bc6f-9ab457af1ab9'$q$);
SELECT pg_temp.rejects('market_early_resolution',$q$UPDATE discovery_markets SET revision=3,status='resolved',latest_record_id='0b007af2-39bc-4b1e-b4c6-c75023c1206c' WHERE id='61089abf-aa3c-475e-bc6f-9ab457af1ab9'$q$);
SELECT pg_temp.rejects('market_owner_fk',$q$INSERT INTO discovery_markets(tenant_id,owner_id,id,record_id,latest_record_id,definition_sha256,consent_revision,closes_at,state_cipher,state_sha256)
 VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','1fcb6e8c-5f8e-46c0-8edd-10c2dde2240e','90b17ad4-4a78-4ef2-a26e-585eafde6cf9','209e1e38-0edf-40e3-835b-f63541ec1154','209e1e38-0edf-40e3-835b-f63541ec1154',repeat('b',64),1,clock_timestamp()+interval '1 hour','\x01',repeat('c',64))$q$);
SELECT pg_temp.rejects('market_receipt_replay',$q$INSERT INTO discovery_market_events(tenant_id,owner_id,market_id,revision,record_id,state_sha256,action)
 VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','61089abf-aa3c-475e-bc6f-9ab457af1ab9',1,'8f752886-d056-4677-8e51-fa03a7684214',repeat('d',64),'traded')$q$);
INSERT INTO discovery_markets(tenant_id,owner_id,id,record_id,latest_record_id,definition_sha256,consent_revision,closes_at,state_cipher,state_sha256)
 VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','f773918d-a053-44b3-a942-e28ea58280c7','1f0522ea-87d9-486d-a69f-49bdb52bd8e8','1f0522ea-87d9-486d-a69f-49bdb52bd8e8',repeat('b',64),1,clock_timestamp()-interval '1 hour','\x01',repeat('c',64));
SELECT pg_temp.rejects('market_late_trade',$q$UPDATE discovery_markets SET revision=2,latest_record_id='33489c44-5c44-40e7-be2c-a99cdf5d6e53' WHERE id='f773918d-a053-44b3-a942-e28ea58280c7'$q$);
UPDATE discovery_markets SET revision=2,status='resolved',latest_record_id='33489c44-5c44-40e7-be2c-a99cdf5d6e53' WHERE id='f773918d-a053-44b3-a942-e28ea58280c7';
SELECT pg_temp.check_true('market_resolved_after_close',(SELECT status='resolved' FROM discovery_markets WHERE id='f773918d-a053-44b3-a942-e28ea58280c7'));
SELECT pg_temp.rejects('market_no_second_resolution',$q$UPDATE discovery_markets SET revision=3,status='resolved',latest_record_id='ef947567-441c-45ed-9b81-b5489f30e23a' WHERE id='f773918d-a053-44b3-a942-e28ea58280c7'$q$);
SELECT pg_temp.rejects('market_no_reopen',$q$UPDATE discovery_markets SET revision=3,status='open',latest_record_id='ef947567-441c-45ed-9b81-b5489f30e23a' WHERE id='f773918d-a053-44b3-a942-e28ea58280c7'$q$);
INSERT INTO assurance_dp_budgets(tenant_id,owner_id,dataset_id,binding_sha256,budget_micros) VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','00119878-f97b-4d93-88ba-ddd4e8f9f240',repeat('e',64),1000000);
INSERT INTO assurance_dp_members(tenant_id,owner_id,member_id,dataset_id) VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','c4367b3b-1112-45ac-83d0-5670cc45cdcc','00119878-f97b-4d93-88ba-ddd4e8f9f240');
UPDATE assurance_dp_budgets SET spent_micros=500000 WHERE dataset_id='00119878-f97b-4d93-88ba-ddd4e8f9f240';
SELECT pg_temp.check_true('dp_charged',(SELECT spent_micros=500000 FROM assurance_dp_budgets WHERE dataset_id='00119878-f97b-4d93-88ba-ddd4e8f9f240'));
SELECT pg_temp.rejects('dp_cannot_refund',$q$UPDATE assurance_dp_budgets SET spent_micros=400000 WHERE dataset_id='00119878-f97b-4d93-88ba-ddd4e8f9f240'$q$);
SELECT pg_temp.rejects('dp_cannot_overspend',$q$UPDATE assurance_dp_budgets SET spent_micros=1000001 WHERE dataset_id='00119878-f97b-4d93-88ba-ddd4e8f9f240'$q$);
SELECT pg_temp.rejects('dp_cannot_raise_budget',$q$UPDATE assurance_dp_budgets SET budget_micros=2000000 WHERE dataset_id='00119878-f97b-4d93-88ba-ddd4e8f9f240'$q$);
SELECT pg_temp.rejects('dp_member_cannot_reenroll',$q$INSERT INTO assurance_dp_members(tenant_id,owner_id,member_id,dataset_id) VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','c4367b3b-1112-45ac-83d0-5670cc45cdcc','00119878-f97b-4d93-88ba-ddd4e8f9f240')$q$);
SELECT pg_temp.rejects('dp_orphan_owner',$q$INSERT INTO assurance_dp_budgets(tenant_id,owner_id,dataset_id,binding_sha256,budget_micros) VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','0faf4ef2-3a2e-46c2-b43d-0a5b90b228e3','b629033e-4bcb-45c6-a049-7e78702e528e',repeat('e',64),1000000)$q$);
INSERT INTO assurance_dp_releases(tenant_id,owner_id,dataset_id,query_sha256,epsilon_micros,record_id) VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','00119878-f97b-4d93-88ba-ddd4e8f9f240',repeat('f',64),500000,'00ea52c7-ac77-4ccc-bfac-fde4b3604786');
SELECT pg_temp.rejects('dp_duplicate_query',$q$INSERT INTO assurance_dp_releases(tenant_id,owner_id,dataset_id,query_sha256,epsilon_micros,record_id) VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','00119878-f97b-4d93-88ba-ddd4e8f9f240',repeat('f',64),500000,'73c715f3-88f8-4867-a7d4-0f9b154c57bd')$q$);
INSERT INTO assurance_bounties(tenant_id,owner_id,id,approval_id,provider_id,policy_sha256,request_sha256,request_cipher,receipt_key,max_amount_minor,currency,approval_expires_at,state)
 VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','4d35e1b9-5677-4e1d-aa0e-ce1fa6dac970','7cffa1e4-afb1-4cbd-b2d3-6e43a0b2e3b6','approved_provider',repeat('a',64),repeat('b',64),'\x01',repeat('A',43)||'=',100,'USD',clock_timestamp()+interval '1 hour','unknown');
SELECT pg_temp.rejects('bounty_repeated_dispatch',$q$INSERT INTO assurance_bounties(tenant_id,owner_id,id,approval_id,provider_id,policy_sha256,request_sha256,request_cipher,receipt_key,max_amount_minor,currency,approval_expires_at,state)
 VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','ddb3497d-b51d-4d70-b801-52eefd907382','7cffa1e4-afb1-4cbd-b2d3-6e43a0b2e3b6','approved_provider',repeat('a',64),repeat('b',64),'\x01',repeat('A',43)||'=',100,'USD',clock_timestamp()+interval '1 hour','unknown')$q$);
SELECT pg_temp.rejects('bounty_receipt_required',$q$UPDATE assurance_bounties SET state='accepted',receipt_sequence=1 WHERE id='4d35e1b9-5677-4e1d-aa0e-ce1fa6dac970'$q$);
UPDATE assurance_bounties SET state='accepted',receipt_sequence=1,receipt_sha256=repeat('c',64),receipt_record_id='60b934ea-ba09-45eb-bf0a-0825e159eccf',provider_receipt_id='receipt-1' WHERE id='4d35e1b9-5677-4e1d-aa0e-ce1fa6dac970';
SELECT pg_temp.check_true('bounty_accepted',(SELECT state='accepted' AND receipt_sequence=1 FROM assurance_bounties WHERE id='4d35e1b9-5677-4e1d-aa0e-ce1fa6dac970'));
SELECT pg_temp.rejects('bounty_cannot_regress_unknown',$q$UPDATE assurance_bounties SET state='unknown',receipt_sequence=2 WHERE id='4d35e1b9-5677-4e1d-aa0e-ce1fa6dac970'$q$);
SELECT pg_temp.rejects('bounty_stale_sequence',$q$UPDATE assurance_bounties SET state='completed',receipt_sequence=1 WHERE id='4d35e1b9-5677-4e1d-aa0e-ce1fa6dac970'$q$);
UPDATE assurance_bounties SET state='completed',receipt_sequence=2,receipt_sha256=repeat('d',64),receipt_record_id='3001f5ee-6c24-429e-a804-f5c283584ccc' WHERE id='4d35e1b9-5677-4e1d-aa0e-ce1fa6dac970';
SELECT pg_temp.rejects('bounty_terminal',$q$UPDATE assurance_bounties SET state='rejected',receipt_sequence=3 WHERE id='4d35e1b9-5677-4e1d-aa0e-ce1fa6dac970'$q$);
SELECT set_config('skylee.tenant','61eee5c3-6e82-4a04-b739-9f18058a0fc0',true);
SELECT pg_temp.check_true('market_other_tenant_hidden',(SELECT count(*)=0 FROM discovery_markets WHERE id='61089abf-aa3c-475e-bc6f-9ab457af1ab9'));
SELECT pg_temp.check_true('dp_other_tenant_hidden',(SELECT count(*)=0 FROM assurance_dp_budgets WHERE dataset_id='00119878-f97b-4d93-88ba-ddd4e8f9f240'));
SELECT pg_temp.check_true('bounty_other_tenant_hidden',(SELECT count(*)=0 FROM assurance_bounties WHERE id='4d35e1b9-5677-4e1d-aa0e-ce1fa6dac970'));
SELECT pg_temp.rejects('dp_wrong_tenant_insert',$q$INSERT INTO assurance_dp_budgets(tenant_id,owner_id,dataset_id,binding_sha256,budget_micros) VALUES('ed31a7ca-18cc-4dae-b431-cc6f8375156c','6ad96222-8b35-4f9b-b58b-75ed71cc7a71','b0a58e1d-e53d-4040-b7cc-db9cc01551be',repeat('e',64),1000000)$q$);
RESET ROLE;
SELECT set_config('skylee.tenant','ed31a7ca-18cc-4dae-b431-cc6f8375156c',true);
SELECT pg_temp.rejects('market_policy_trigger',$q$UPDATE discovery_markets SET definition_sha256=repeat('f',64),revision=3,latest_record_id='0b007af2-39bc-4b1e-b4c6-c75023c1206c' WHERE id='61089abf-aa3c-475e-bc6f-9ab457af1ab9'$q$);
SELECT pg_temp.rejects('dp_policy_trigger',$q$UPDATE assurance_dp_budgets SET binding_sha256=repeat('f',64) WHERE dataset_id='00119878-f97b-4d93-88ba-ddd4e8f9f240'$q$);
UPDATE sovereign_consents SET revision=2,enabled=false WHERE tenant_id='ed31a7ca-18cc-4dae-b431-cc6f8375156c' AND owner_id='6ad96222-8b35-4f9b-b58b-75ed71cc7a71' AND scope='memory';
SELECT discovery_maintenance();
SELECT pg_temp.check_true('market_cipher_retired',(SELECT status='retired' AND state_cipher IS NULL AND revision=3 FROM discovery_markets WHERE id='61089abf-aa3c-475e-bc6f-9ab457af1ab9'));
SELECT pg_temp.check_true('resolved_cipher_retired',(SELECT status='retired' AND state_cipher IS NULL FROM discovery_markets WHERE id='f773918d-a053-44b3-a942-e28ea58280c7'));
SELECT pg_temp.check_true('dp_budget_survives_withdrawal',(SELECT spent_micros=500000 FROM assurance_dp_budgets WHERE dataset_id='00119878-f97b-4d93-88ba-ddd4e8f9f240'));
SELECT pg_temp.rejects('retired_market_terminal',$q$UPDATE discovery_markets SET status='open',revision=4,state_cipher='\x01',latest_record_id='0b007af2-39bc-4b1e-b4c6-c75023c1206c' WHERE id='61089abf-aa3c-475e-bc6f-9ab457af1ab9'$q$);
SELECT 'SKYLEE_V5_DATABASE_CHECKS_PASSED:' || count(*) FROM discovery_checks;
ROLLBACK;
