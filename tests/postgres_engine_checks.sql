-- Real PostgreSQL checks; run only as schema owner in a disposable *_test database.
-- Suitable for psql -v ON_ERROR_STOP=1 -f, or postgres --single -j through stdin.
BEGIN;
SET LOCAL search_path=skylee,public,pg_temp;
DO $$ BEGIN
 IF current_database() NOT LIKE '%\_test' ESCAPE '\' THEN RAISE EXCEPTION 'Disposable *_test database required'; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_extension WHERE extname='vector') THEN RAISE EXCEPTION 'Actual pgvector extension required'; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_extension WHERE extname='pgcrypto') THEN RAISE EXCEPTION 'Actual pgcrypto extension required'; END IF;
END $$;
CREATE TEMP TABLE v3_fixture ON COMMIT DROP AS SELECT
 gen_random_uuid() AS a,gen_random_uuid() AS b,gen_random_uuid() AS ua,gen_random_uuid() AS ub,gen_random_uuid() AS uc,
 gen_random_uuid() AS uf,gen_random_uuid() AS f,gen_random_uuid() AS cv,gen_random_uuid() AS i1,gen_random_uuid() AS i2,
 gen_random_uuid() AS r1,gen_random_uuid() AS r2,gen_random_uuid() AS r3,gen_random_uuid() AS rb,gen_random_uuid() AS rc,
 gen_random_uuid() AS c1,gen_random_uuid() AS c2,gen_random_uuid() AS task,gen_random_uuid() AS job,
 gen_random_uuid() AS old_lease,gen_random_uuid() AS new_lease;
GRANT SELECT ON v3_fixture TO skylee_app,skylee_worker;
INSERT INTO tenants SELECT a,now() FROM v3_fixture UNION ALL SELECT b,now() FROM v3_fixture;
INSERT INTO users(tenant_id,id) SELECT a,ua FROM v3_fixture UNION ALL SELECT a,ub FROM v3_fixture
 UNION ALL SELECT a,uc FROM v3_fixture UNION ALL SELECT b,uf FROM v3_fixture;
INSERT INTO conversations(tenant_id,id,owner_id) SELECT a,cv,ua FROM v3_fixture;
INSERT INTO user_files(tenant_id,id,owner_id,filename_cipher,mime_type,size_bytes,object_key,sha256,key_ref,state)
 SELECT a,f,ua,'x'::bytea,'text/plain',1,f::text,repeat('0',64),'synthetic','ready' FROM v3_fixture;
INSERT INTO interaction_logs(tenant_id,id,owner_id,conversation_id,raw_cipher,key_ref,state,prompt_version)
 SELECT a,i1,ua,cv,'x'::bytea,'synthetic','complete','synthetic' FROM v3_fixture;
INSERT INTO interaction_files(tenant_id,interaction_id,file_id,owner_id) SELECT a,i1,f,ua FROM v3_fixture;
INSERT INTO interaction_logs(tenant_id,id,owner_id,conversation_id,parent_id,raw_cipher,key_ref,state,prompt_version)
 SELECT a,i2,ua,cv,i1,'x'::bytea,'synthetic','complete','synthetic' FROM v3_fixture;
INSERT INTO sovereign_records(tenant_id,id,owner_id,kind,envelope,content_hash,parents)
 SELECT a,r1,ua,'synthetic','x'::bytea,repeat('0',64),ARRAY[f] FROM v3_fixture UNION ALL
 SELECT a,r2,ua,'synthetic','x'::bytea,repeat('0',64),ARRAY[r1] FROM v3_fixture UNION ALL
 SELECT a,r3,ua,'synthetic','x'::bytea,repeat('0',64),ARRAY[i2] FROM v3_fixture;
UPDATE interaction_logs i SET sovereign_source_ids=ARRAY[v.r2] FROM v3_fixture v WHERE i.id=v.i2 AND i.tenant_id=v.a;
INSERT INTO sovereign_contributions(tenant_id,id,owner_id,scope,record_id,envelope,consent_revision)
 SELECT a,c1,ua,'shared_patterns',r1,'x'::bytea,1 FROM v3_fixture;
INSERT INTO sovereign_records(tenant_id,id,owner_id,kind,envelope,content_hash,shared_parents)
 SELECT a,rb,ub,'synthetic','x'::bytea,repeat('0',64),ARRAY[c1] FROM v3_fixture;
INSERT INTO sovereign_contributions(tenant_id,id,owner_id,scope,record_id,envelope,consent_revision)
 SELECT a,c2,ub,'shared_patterns',rb,'x'::bytea,1 FROM v3_fixture;
INSERT INTO sovereign_records(tenant_id,id,owner_id,kind,envelope,content_hash,shared_parents)
 SELECT a,rc,uc,'synthetic','x'::bytea,repeat('0',64),ARRAY[c2] FROM v3_fixture;
INSERT INTO sovereign_tasks(tenant_id,id,owner_id,operation,payload_cipher,result_cipher,request_hash,idempotency_key,consent_snapshot,state,source_ids)
 SELECT a,task,ua,'formal.solve','x'::bytea,'x'::bytea,repeat('0',64),gen_random_uuid(),'{}','complete',ARRAY[i2] FROM v3_fixture;
INSERT INTO jobs(id,tenant_id,owner_id,kind,resource_id,status,attempts,lease_token,lease_until)
 SELECT job,a,ua,'sovereign',task,'running',1,old_lease,now()+interval '5 minutes' FROM v3_fixture;
INSERT INTO few_shot_examples(tenant_id,owner_id,interaction_id,example_cipher,embedding,score,status)
 SELECT a,ua,i2,'x'::bytea,array_fill(0::real,ARRAY[384])::vector,1,'approved' FROM v3_fixture;
INSERT INTO semantic_cache(tenant_id,owner_id,cache_key,scope_hash,embedding,response_cipher,model,expires_at)
 SELECT a,ua,'synthetic','synthetic',array_fill(0::real,ARRAY[384])::vector,'x'::bytea,'synthetic',now()+interval '1 day' FROM v3_fixture;
INSERT INTO inspection_grants(tenant_id,owner_id,admin_id,resource_id,kind,expires_at)
 SELECT a,ua,ub,i2,'interaction',now()+interval '1 day' FROM v3_fixture;
SET LOCAL ROLE skylee_app;
SELECT set_config('skylee.tenant',(SELECT a::text FROM v3_fixture),true);
DO $$ DECLARE f record; n integer; BEGIN
 SELECT * INTO f FROM v3_fixture;
 IF current_user<>'skylee_app' OR current_setting('is_superuser')<>'off' THEN RAISE EXCEPTION 'Role test is not running as restricted app'; END IF;
 IF (SELECT count(*) FROM users)<>3 THEN RAISE EXCEPTION 'Tenant RLS leaked users'; END IF;
 IF EXISTS(SELECT 1 FROM users WHERE tenant_id=f.b) THEN RAISE EXCEPTION 'Cross-tenant row visible'; END IF;
 BEGIN
   INSERT INTO users(tenant_id,id) VALUES(f.b,gen_random_uuid());
   RAISE EXCEPTION 'Cross-tenant insert unexpectedly succeeded';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 BEGIN
   PERFORM claim_job();
   RAISE EXCEPTION 'Application unexpectedly claimed worker job';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
 PERFORM append_audit(f.a,f.ua,'synthetic.engine.validation',NULL,'{}');
 BEGIN
   UPDATE platform_audit_events SET event_type='tampered' WHERE tenant_id=f.a;
   RAISE EXCEPTION 'Audit rewrite unexpectedly succeeded';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SET LOCAL ROLE skylee_worker;
DO $$ DECLARE f record; n integer; BEGIN
 SELECT * INTO f FROM v3_fixture;
 IF current_user<>'skylee_worker' OR current_setting('is_superuser')<>'off' THEN RAISE EXCEPTION 'Role test is not running as restricted worker'; END IF;
 IF NOT EXISTS(SELECT 1 FROM jobs WHERE id=f.job AND tenant_id=f.a AND owner_id=f.ua AND status='running' AND lease_token=f.old_lease AND lease_until>now()) THEN RAISE EXCEPTION 'Current lease not visible'; END IF;
 UPDATE jobs SET lease_token=f.new_lease WHERE id=f.job;
 IF EXISTS(SELECT 1 FROM jobs WHERE id=f.job AND lease_token=f.old_lease AND lease_until>now()) THEN RAISE EXCEPTION 'Stale lease still qualified'; END IF;
 -- Exercise the actual source trigger under the worker role, including inspection-grant updates.
 UPDATE user_files SET deleted_at=now(),state='deleted' WHERE tenant_id=f.a AND id=f.f;
 SELECT count(*) INTO n FROM sovereign_records WHERE tenant_id=f.a AND id=ANY(ARRAY[f.r1,f.r2,f.r3,f.rb,f.rc]) AND state='revoked' AND envelope IS NULL;
 IF n<>5 THEN RAISE EXCEPTION 'Recursive private/shared lineage revocation failed: %',n; END IF;
 IF EXISTS(SELECT 1 FROM sovereign_contributions WHERE tenant_id=f.a AND id=ANY(ARRAY[f.c1,f.c2]) AND withdrawn_at IS NULL) THEN RAISE EXCEPTION 'Downstream shared publication remains active'; END IF;
 IF EXISTS(SELECT 1 FROM few_shot_examples WHERE tenant_id=f.a AND interaction_id=f.i2 AND status<>'revoked') THEN RAISE EXCEPTION 'Derived few-shot example remains active'; END IF;
 IF EXISTS(SELECT 1 FROM semantic_cache WHERE tenant_id=f.a AND owner_id=f.ua AND expires_at>now()) THEN RAISE EXCEPTION 'Owner cache was not invalidated'; END IF;
 IF EXISTS(SELECT 1 FROM inspection_grants WHERE tenant_id=f.a AND resource_id=f.i2 AND revoked_at IS NULL) THEN RAISE EXCEPTION 'Derived inspection grant remains active'; END IF;
 IF EXISTS(SELECT 1 FROM sovereign_tasks WHERE tenant_id=f.a AND id=f.task AND (state<>'cancelled' OR result_cipher IS NOT NULL)) THEN RAISE EXCEPTION 'Derived task result remains active'; END IF;
END $$;
RESET ROLE;
SELECT jsonb_build_object('result','passed','engine',version(),'vector',(SELECT extversion FROM pg_extension WHERE extname='vector'),
 'checks',ARRAY['actual restricted roles','tenant RLS read/write','app cannot claim worker jobs','audit append and rewrite denial',
 'stale lease predicate','worker source-deletion trigger','record and interaction lineage traversal','recursive shared publication withdrawal',
 'few-shot revocation','cache invalidation','inspection grant invalidation','task result invalidation']) AS validation_report;
ROLLBACK;
