CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE SCHEMA IF NOT EXISTS skylee;
SET search_path = skylee,public;
CREATE TABLE tenants(id uuid PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE users(tenant_id uuid NOT NULL REFERENCES tenants, id uuid NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(tenant_id,id));
CREATE TABLE conversations(tenant_id uuid NOT NULL, id uuid NOT NULL, owner_id uuid NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), deleted_at timestamptz, PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,id,owner_id), FOREIGN KEY(tenant_id,owner_id) REFERENCES users);
CREATE TABLE user_files(
 tenant_id uuid NOT NULL, id uuid NOT NULL, owner_id uuid NOT NULL, filename_cipher bytea NOT NULL, mime_type text NOT NULL,
 size_bytes bigint NOT NULL CHECK(size_bytes>=0), object_key text NOT NULL UNIQUE, sha256 text NOT NULL CHECK(length(sha256)=64), key_ref text NOT NULL,
 state text NOT NULL CHECK(state IN ('queued','processing','ready','failed','deleted')), created_at timestamptz NOT NULL DEFAULT now(), deleted_at timestamptz,
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,id,owner_id), FOREIGN KEY(tenant_id,owner_id) REFERENCES users);
CREATE TABLE document_pages(tenant_id uuid NOT NULL, file_id uuid NOT NULL, owner_id uuid NOT NULL, page int NOT NULL CHECK(page>0), parsed_cipher bytea NOT NULL, parser text NOT NULL, key_ref text NOT NULL, PRIMARY KEY(tenant_id,file_id,page), FOREIGN KEY(tenant_id,file_id,owner_id) REFERENCES user_files(tenant_id,id,owner_id) ON DELETE CASCADE);
CREATE TABLE parent_chunks(tenant_id uuid NOT NULL, id uuid NOT NULL, file_id uuid NOT NULL, owner_id uuid NOT NULL, page int NOT NULL, ordinal int NOT NULL, text_redacted text NOT NULL, content_hash text NOT NULL, PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,id,owner_id,file_id), UNIQUE(tenant_id,file_id,page,ordinal), FOREIGN KEY(tenant_id,file_id,page) REFERENCES document_pages ON DELETE CASCADE, FOREIGN KEY(tenant_id,file_id,owner_id) REFERENCES user_files(tenant_id,id,owner_id) ON DELETE CASCADE);
CREATE TABLE child_chunks(tenant_id uuid NOT NULL,id uuid NOT NULL, parent_id uuid NOT NULL, file_id uuid NOT NULL,owner_id uuid NOT NULL,ordinal int NOT NULL,text_redacted text NOT NULL,embedding vector(384) NOT NULL, fts tsvector GENERATED ALWAYS AS(to_tsvector('simple',text_redacted)) STORED,PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,parent_id,ordinal),FOREIGN KEY(tenant_id,parent_id,owner_id,file_id) REFERENCES parent_chunks(tenant_id,id,owner_id,file_id) ON DELETE CASCADE);
CREATE INDEX child_dense ON child_chunks USING hnsw(embedding vector_cosine_ops);
CREATE INDEX child_sparse ON child_chunks USING gin(fts);
CREATE INDEX child_scope ON child_chunks(tenant_id,owner_id,file_id);
CREATE TABLE graph_edges(tenant_id uuid NOT NULL,src uuid NOT NULL,dst uuid NOT NULL,relation text NOT NULL CHECK(relation IN ('NEXT','PREVIOUS')),PRIMARY KEY(tenant_id,src,dst,relation),FOREIGN KEY(tenant_id,src) REFERENCES parent_chunks ON DELETE CASCADE,FOREIGN KEY(tenant_id,dst) REFERENCES parent_chunks ON DELETE CASCADE);
CREATE TABLE prompt_versions(tenant_id uuid NOT NULL,version text NOT NULL, instructions text NOT NULL, state text NOT NULL CHECK(state IN ('candidate','active','retired')),created_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(tenant_id,version));
CREATE UNIQUE INDEX one_active_prompt ON prompt_versions(tenant_id) WHERE state='active';
CREATE TABLE interaction_logs(
 tenant_id uuid NOT NULL,id uuid NOT NULL,owner_id uuid NOT NULL,conversation_id uuid NOT NULL,parent_id uuid,
 raw_cipher bytea NOT NULL, compiled_cipher bytea, pii_cipher bytea, response_cipher bytea,key_ref text NOT NULL,
 prompt_redacted text NOT NULL DEFAULT '', response_redacted text NOT NULL DEFAULT '', search_embedding vector(384),
 fts tsvector GENERATED ALWAYS AS(to_tsvector('simple',prompt_redacted||' '||response_redacted)) STORED,
 state text NOT NULL CHECK(state IN ('accepted','streaming','complete','interrupted','failed')), prompt_version text NOT NULL, provider text,model text,
 prompt_tokens int,completion_tokens int,cost_usd numeric(20,8),latency_ms bigint,ttft_ms bigint,feedback smallint CHECK(feedback IN(-1,1)),
 created_at timestamptz NOT NULL DEFAULT now(),finished_at timestamptz,deleted_at timestamptz,
 PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,id,conversation_id,owner_id),UNIQUE(tenant_id,id,owner_id),
 FOREIGN KEY(tenant_id,conversation_id,owner_id) REFERENCES conversations(tenant_id,id,owner_id),
 FOREIGN KEY(tenant_id,parent_id,conversation_id,owner_id) REFERENCES interaction_logs(tenant_id,id,conversation_id,owner_id));
CREATE INDEX interaction_search ON interaction_logs USING gin(fts);
CREATE INDEX interaction_dense ON interaction_logs USING hnsw(search_embedding vector_cosine_ops);
CREATE INDEX interaction_owner ON interaction_logs(tenant_id,owner_id,created_at DESC);
CREATE TABLE interaction_files(tenant_id uuid NOT NULL,interaction_id uuid NOT NULL,file_id uuid NOT NULL,owner_id uuid NOT NULL,PRIMARY KEY(tenant_id,interaction_id,file_id), FOREIGN KEY(tenant_id,interaction_id,owner_id) REFERENCES interaction_logs(tenant_id,id,owner_id) ON DELETE CASCADE,FOREIGN KEY(tenant_id,file_id,owner_id) REFERENCES user_files(tenant_id,id,owner_id) ON DELETE CASCADE);
CREATE TABLE output_frames(tenant_id uuid NOT NULL,interaction_id uuid NOT NULL,seq int NOT NULL CHECK(seq>=0),cipher bytea NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(tenant_id,interaction_id,seq),FOREIGN KEY(tenant_id,interaction_id) REFERENCES interaction_logs ON DELETE CASCADE);
CREATE TABLE retrieval_traces(tenant_id uuid NOT NULL,interaction_id uuid NOT NULL,rank int NOT NULL,parent_id uuid,score real NOT NULL,citation text NOT NULL,context_cipher bytea NOT NULL,PRIMARY KEY(tenant_id,interaction_id,rank),FOREIGN KEY(tenant_id,interaction_id) REFERENCES interaction_logs ON DELETE CASCADE);
CREATE TABLE inference_attempts(tenant_id uuid NOT NULL,id uuid NOT NULL DEFAULT gen_random_uuid(),interaction_id uuid NOT NULL,provider text NOT NULL,model text NOT NULL,stage text NOT NULL,outcome text NOT NULL,ttft_ms bigint,created_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,interaction_id) REFERENCES interaction_logs ON DELETE CASCADE);
CREATE TABLE semantic_cache(tenant_id uuid NOT NULL,owner_id uuid NOT NULL,cache_key text NOT NULL,scope_hash text NOT NULL,embedding vector(384) NOT NULL,response_cipher bytea NOT NULL,model text NOT NULL,expires_at timestamptz NOT NULL,PRIMARY KEY(tenant_id,owner_id,cache_key),FOREIGN KEY(tenant_id,owner_id) REFERENCES users);
CREATE INDEX cache_dense ON semantic_cache USING hnsw(embedding vector_cosine_ops);
CREATE TABLE evaluations(tenant_id uuid NOT NULL,interaction_id uuid NOT NULL,judge_version text NOT NULL,faithfulness real NOT NULL CHECK(faithfulness BETWEEN 0 AND 1),context_recall real NOT NULL CHECK(context_recall BETWEEN 0 AND 1),adherence real NOT NULL CHECK(adherence BETWEEN 0 AND 1),report_cipher bytea NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(tenant_id,interaction_id,judge_version),FOREIGN KEY(tenant_id,interaction_id) REFERENCES interaction_logs ON DELETE CASCADE);
CREATE TABLE few_shot_examples(tenant_id uuid NOT NULL,id uuid NOT NULL DEFAULT gen_random_uuid(),owner_id uuid NOT NULL,interaction_id uuid NOT NULL,example_cipher bytea NOT NULL,embedding vector(384) NOT NULL,score real NOT NULL CHECK(score BETWEEN 0 AND 1),status text NOT NULL DEFAULT 'candidate' CHECK(status IN ('candidate','approved','rejected','revoked')),reviewed_by uuid,reviewed_at timestamptz,PRIMARY KEY(tenant_id,id),UNIQUE(tenant_id,interaction_id),FOREIGN KEY(tenant_id,interaction_id,owner_id) REFERENCES interaction_logs(tenant_id,id,owner_id) ON DELETE CASCADE);
CREATE INDEX examples_dense ON few_shot_examples USING hnsw(embedding vector_cosine_ops);
CREATE TABLE jobs(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),tenant_id uuid NOT NULL,owner_id uuid NOT NULL,kind text NOT NULL CHECK(kind IN ('ingest','evaluate','purge_file','purge_interaction')),resource_id uuid NOT NULL,status text NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','done','dead')),attempts int NOT NULL DEFAULT 0,max_attempts int NOT NULL DEFAULT 3,available_at timestamptz NOT NULL DEFAULT now(),lease_until timestamptz,lease_token uuid,error_code text,created_at timestamptz NOT NULL DEFAULT now(),UNIQUE(tenant_id,kind,resource_id));
CREATE INDEX jobs_claim ON jobs(status,available_at,lease_until);
CREATE FUNCTION claim_job() RETURNS SETOF jobs LANGUAGE sql SECURITY DEFINER SET search_path=skylee,public,pg_temp AS $$
 WITH dead AS (UPDATE jobs SET status='dead',error_code='lease_exhausted' WHERE status='running' AND lease_until<now() AND attempts>=max_attempts RETURNING tenant_id,kind,resource_id) UPDATE user_files f SET state='failed' FROM dead d WHERE d.kind='ingest' AND f.tenant_id=d.tenant_id AND f.id=d.resource_id AND f.state<>'deleted';
 WITH candidate AS (SELECT id FROM jobs WHERE attempts<max_attempts AND ((status='queued' AND available_at<=now()) OR (status='running' AND lease_until<now())) ORDER BY available_at FOR UPDATE SKIP LOCKED LIMIT 1)
 UPDATE jobs j SET status='running',attempts=j.attempts+1,lease_until=now()+interval '5 minutes',lease_token=gen_random_uuid() FROM candidate c WHERE j.id=c.id RETURNING j.*;
$$;
REVOKE ALL ON FUNCTION claim_job() FROM PUBLIC;
-- Included by schema.sql; payloads must be content-free. Sensitive inspection is separately recorded.
CREATE TABLE audit_heads(tenant_id uuid PRIMARY KEY,last_seq bigint NOT NULL,last_hash bytea NOT NULL);
CREATE TABLE platform_audit_events(tenant_id uuid NOT NULL,seq bigint NOT NULL,actor_id uuid NOT NULL,event_type text NOT NULL,resource_id uuid,metadata jsonb NOT NULL,created_at timestamptz NOT NULL,prev_hash bytea NOT NULL,event_hash bytea NOT NULL,PRIMARY KEY(tenant_id,created_at,seq)) PARTITION BY RANGE(created_at);
CREATE TABLE platform_audit_default PARTITION OF platform_audit_events DEFAULT;
CREATE INDEX platform_events_scope ON platform_audit_events(tenant_id,actor_id,created_at DESC);
CREATE INDEX platform_events_kind ON platform_audit_events(tenant_id,event_type,created_at DESC);
CREATE TABLE admin_access_logs(tenant_id uuid NOT NULL,id uuid NOT NULL DEFAULT gen_random_uuid(),admin_id uuid NOT NULL,target_user_id uuid NOT NULL,resource_id uuid NOT NULL,action text NOT NULL,purpose text NOT NULL,created_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(tenant_id,id));
CREATE FUNCTION append_audit(t uuid,a uuid,k text,r uuid,m jsonb) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=skylee,public,pg_temp AS $$
DECLARE n bigint; p bytea; h bytea; ts timestamptz:=clock_timestamp(); BEGIN
 IF t IS DISTINCT FROM nullif(current_setting('skylee.tenant',true),'')::uuid THEN RAISE EXCEPTION 'tenant mismatch'; END IF;
 INSERT INTO audit_heads VALUES(t,0,decode(repeat('00',32),'hex')) ON CONFLICT DO NOTHING;
 SELECT last_seq+1,last_hash INTO n,p FROM audit_heads WHERE tenant_id=t FOR UPDATE;
 h:=digest(p||convert_to(jsonb_build_array(t,n,a,k,r,m,to_char(ts AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))::text,'UTF8'),'sha256');
 INSERT INTO platform_audit_events VALUES(t,n,a,k,r,m,ts,p,h);
 UPDATE audit_heads SET last_seq=n,last_hash=h WHERE tenant_id=t; RETURN n;
END $$;
REVOKE ALL ON FUNCTION append_audit(uuid,uuid,text,uuid,jsonb) FROM PUBLIC;
-- No application role may UPDATE/DELETE audit rows. Export signed heads to independently controlled WORM storage in production.

CREATE TABLE user_sessions(tenant_id uuid NOT NULL,id uuid NOT NULL,owner_id uuid NOT NULL,started_at timestamptz NOT NULL DEFAULT now(),route text NOT NULL DEFAULT 'chat' CHECK(route IN ('chat','documents','settings','workspace','admin')),last_seen_at timestamptz NOT NULL DEFAULT now(),ended_at timestamptz,active_seconds int NOT NULL DEFAULT 0,idle_seconds int NOT NULL DEFAULT 0,PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,owner_id) REFERENCES users);
CREATE INDEX session_activity ON user_sessions(tenant_id,last_seen_at DESC);
CREATE TABLE inspection_grants(tenant_id uuid NOT NULL,id uuid NOT NULL DEFAULT gen_random_uuid(),owner_id uuid NOT NULL,admin_id uuid NOT NULL,session_id uuid,resource_id uuid,kind text NOT NULL CHECK(kind IN ('interaction','file','live')),expires_at timestamptz NOT NULL,revoked_at timestamptz,created_at timestamptz NOT NULL DEFAULT now(),PRIMARY KEY(tenant_id,id),FOREIGN KEY(tenant_id,owner_id) REFERENCES users, CHECK((kind='live' AND session_id IS NOT NULL AND resource_id IS NULL) OR(kind<>'live' AND resource_id IS NOT NULL AND session_id IS NULL)));
CREATE INDEX grant_lookup ON inspection_grants(tenant_id,admin_id,owner_id,expires_at) WHERE revoked_at IS NULL;
-- RLS-safe live aggregation rather than a globally readable materialized view.
CREATE VIEW hourly_activity WITH (security_invoker=true) AS SELECT tenant_id,actor_id,date_trunc('hour',created_at,'UTC') AS hour,count(*) AS events FROM platform_audit_events WHERE event_type IN ('chat.accepted','file.uploaded','feedback','session.started','session.active','route.changed') GROUP BY 1,2,3;

CREATE FUNCTION maintenance(max_age int) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=skylee,public,pg_temp AS $$
BEGIN
 IF max_age<1 OR max_age>3650 THEN RAISE EXCEPTION 'invalid retention policy'; END IF;
 WITH expired AS (UPDATE user_files SET state='deleted',deleted_at=now() WHERE deleted_at IS NULL AND created_at<now()-make_interval(days=>max_age) RETURNING tenant_id,owner_id,id) INSERT INTO jobs(tenant_id,owner_id,kind,resource_id) SELECT tenant_id,owner_id,'purge_file',id FROM expired ON CONFLICT DO NOTHING;
 WITH expired AS (UPDATE interaction_logs SET deleted_at=now() WHERE deleted_at IS NULL AND created_at<now()-make_interval(days=>max_age) AND state IN ('complete','failed','interrupted') RETURNING tenant_id,owner_id,id) INSERT INTO jobs(tenant_id,owner_id,kind,resource_id) SELECT tenant_id,owner_id,'purge_interaction',id FROM expired ON CONFLICT DO NOTHING;
 UPDATE interaction_logs SET state='interrupted',finished_at=now() WHERE state IN ('accepted','streaming') AND created_at<now()-interval '1 hour';
 UPDATE user_sessions SET ended_at=last_seen_at WHERE ended_at IS NULL AND last_seen_at<now()-interval '30 seconds';
 DELETE FROM semantic_cache WHERE expires_at<now();
 UPDATE inspection_grants g SET revoked_at=now() WHERE revoked_at IS NULL AND (expires_at<now() OR (kind='file' AND EXISTS(SELECT 1 FROM user_files f WHERE f.tenant_id=g.tenant_id AND f.id=g.resource_id AND f.deleted_at IS NOT NULL)) OR (kind='interaction' AND EXISTS(SELECT 1 FROM interaction_logs i WHERE i.tenant_id=g.tenant_id AND i.id=g.resource_id AND i.deleted_at IS NOT NULL)));
END $$;
REVOKE ALL ON FUNCTION maintenance(int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION maintenance(int) TO skylee_worker;
-- Tenant RLS is defense in depth; owner and privilege checks are also mandatory in service code.
DO $$ DECLARE t text; BEGIN FOREACH t IN ARRAY ARRAY['users','conversations','user_files','document_pages','parent_chunks','child_chunks','graph_edges','prompt_versions','interaction_logs','interaction_files','output_frames','retrieval_traces','inference_attempts','semantic_cache','evaluations','few_shot_examples','jobs','audit_heads','platform_audit_events','admin_access_logs','user_sessions','inspection_grants'] LOOP
 EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',t);
 EXECUTE format('CREATE POLICY tenant_scope ON %I USING (tenant_id = nullif(current_setting(''skylee.tenant'',true),'''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''skylee.tenant'',true),'''')::uuid)',t);
 END LOOP; END $$;
-- Tenant registration is performed only after signed identity verification; tenants contains identifiers only.
GRANT USAGE ON SCHEMA skylee TO skylee_app,skylee_worker;
GRANT SELECT,INSERT ON tenants TO skylee_app;
GRANT SELECT,INSERT,UPDATE ON users,conversations,user_files,interaction_logs,interaction_files,output_frames,retrieval_traces,inference_attempts,semantic_cache,prompt_versions,user_sessions,inspection_grants,jobs TO skylee_app;
GRANT SELECT ON document_pages,parent_chunks,child_chunks,graph_edges,evaluations,few_shot_examples,platform_audit_events,admin_access_logs TO skylee_app;
GRANT UPDATE(status,reviewed_by,reviewed_at) ON few_shot_examples TO skylee_app;
GRANT SELECT,INSERT,UPDATE,DELETE ON user_files,document_pages,parent_chunks,child_chunks,graph_edges,interaction_logs,interaction_files,output_frames,retrieval_traces,inference_attempts,semantic_cache,evaluations,few_shot_examples,jobs,conversations TO skylee_worker;
GRANT SELECT ON users,prompt_versions TO skylee_worker;
GRANT EXECUTE ON FUNCTION claim_job() TO skylee_worker;
GRANT EXECUTE ON FUNCTION append_audit(uuid,uuid,text,uuid,jsonb) TO skylee_app,skylee_worker;
GRANT INSERT ON admin_access_logs TO skylee_app;

-- Additive v2 migration. Run as schema owner with ON_ERROR_STOP.
BEGIN;
SET LOCAL search_path=skylee,public;
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS diagnostic jsonb NOT NULL DEFAULT '{}'::jsonb;
CREATE TABLE IF NOT EXISTS temporal_assertions(
 tenant_id uuid NOT NULL, id uuid NOT NULL DEFAULT gen_random_uuid(), owner_id uuid NOT NULL, file_id uuid NOT NULL, parent_id uuid NOT NULL,
 subject text NOT NULL, predicate text NOT NULL, object_value text NOT NULL, valid_from date NOT NULL, valid_to date NOT NULL,
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(), excerpt text NOT NULL, extractor_version text NOT NULL,
 fts tsvector GENERATED ALWAYS AS(to_tsvector('simple',subject||' '||predicate||' '||object_value)) STORED,
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,parent_id,subject,predicate,object_value,valid_from,valid_to), CHECK(valid_to>=valid_from),
 FOREIGN KEY(tenant_id,parent_id,owner_id,file_id) REFERENCES parent_chunks(tenant_id,id,owner_id,file_id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS temporal_scope ON temporal_assertions(tenant_id,owner_id,file_id,valid_from,valid_to);
CREATE INDEX IF NOT EXISTS temporal_subject ON temporal_assertions(tenant_id,owner_id,subject,predicate);
CREATE INDEX IF NOT EXISTS temporal_fts ON temporal_assertions USING gin(fts);
CREATE TABLE IF NOT EXISTS intelligence_runs(
 tenant_id uuid NOT NULL, interaction_id uuid NOT NULL, owner_id uuid NOT NULL,
 retrieval jsonb NOT NULL, packing jsonb NOT NULL, evidence jsonb NOT NULL, diagnosis jsonb NOT NULL, claim_audit jsonb, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,interaction_id), FOREIGN KEY(tenant_id,interaction_id,owner_id) REFERENCES interaction_logs(tenant_id,id,owner_id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS intelligence_time ON intelligence_runs(tenant_id,created_at DESC);
-- Evaluation fixtures contain synthetic test data only. No raw user traffic in reports.
CREATE TABLE IF NOT EXISTS counterfactual_runs(
 tenant_id uuid NOT NULL REFERENCES tenants,id uuid NOT NULL DEFAULT gen_random_uuid(),submitted_by uuid NOT NULL,suite_digest text NOT NULL,
 baseline_digest text NOT NULL,candidate_digest text NOT NULL, baseline_config jsonb NOT NULL,candidate_config jsonb NOT NULL,
 report jsonb NOT NULL, qualified boolean NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(tenant_id,id), FOREIGN KEY(tenant_id,submitted_by) REFERENCES users);
CREATE TABLE IF NOT EXISTS model_qualifications(
 tenant_id uuid NOT NULL REFERENCES tenants, provider text NOT NULL, model text NOT NULL, provider_digest text NOT NULL, tier int NOT NULL CHECK(tier IN(1,2)),
 run_id uuid NOT NULL, approved_by uuid NOT NULL, quality real NOT NULL CHECK(quality BETWEEN 0 AND 1), expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,provider,model,tier), FOREIGN KEY(tenant_id,run_id) REFERENCES counterfactual_runs ON DELETE CASCADE, FOREIGN KEY(tenant_id,approved_by) REFERENCES users);
DO $$ DECLARE t text; BEGIN FOREACH t IN ARRAY ARRAY['temporal_assertions','intelligence_runs','counterfactual_runs','model_qualifications'] LOOP
 EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',t);
 IF NOT EXISTS(SELECT 1 FROM pg_policies WHERE schemaname='skylee' AND tablename=t AND policyname='tenant_scope') THEN
 EXECUTE format('CREATE POLICY tenant_scope ON %I USING (tenant_id = nullif(current_setting(''skylee.tenant'',true),'''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''skylee.tenant'',true),'''')::uuid)',t);
 END IF; END LOOP; END $$;
GRANT SELECT ON temporal_assertions,counterfactual_runs,model_qualifications TO skylee_app;
GRANT SELECT,INSERT ON intelligence_runs TO skylee_app;
GRANT SELECT,INSERT,DELETE ON temporal_assertions TO skylee_worker;
GRANT SELECT,DELETE ON intelligence_runs TO skylee_worker;
GRANT UPDATE(claim_audit) ON intelligence_runs TO skylee_worker;
GRANT SELECT,INSERT ON counterfactual_runs TO skylee_worker;
GRANT SELECT ON model_qualifications TO skylee_worker;
GRANT INSERT,UPDATE,DELETE ON model_qualifications TO skylee_app;
COMMIT;


-- V3 additive migration. Execute as schema owner after the V2 schema.
BEGIN;
SET LOCAL search_path=skylee,public;
ALTER TABLE interaction_logs ADD COLUMN IF NOT EXISTS sovereign_source_ids uuid[] NOT NULL DEFAULT '{}';
ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_kind_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_kind_check CHECK(kind IN ('ingest','evaluate','purge_file','purge_interaction','sovereign'));

CREATE TABLE IF NOT EXISTS sovereign_consents (
 tenant_id uuid NOT NULL, owner_id uuid NOT NULL, scope text NOT NULL,
 enabled boolean NOT NULL DEFAULT false, revision bigint NOT NULL DEFAULT 1,
 changed_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,owner_id,scope), FOREIGN KEY(tenant_id,owner_id) REFERENCES users,
 CHECK(scope IN ('memory','training','precompute','artifact_execution','simulation','shared_patterns','public_research','matching','desktop_sync')));

CREATE TABLE IF NOT EXISTS sovereign_tasks (
 tenant_id uuid NOT NULL, id uuid NOT NULL, owner_id uuid NOT NULL,
 operation text NOT NULL, payload_cipher bytea NOT NULL, result_cipher bytea,
 request_hash text NOT NULL, idempotency_key uuid NOT NULL,
 consent_snapshot jsonb NOT NULL, state text NOT NULL DEFAULT 'queued',
 generation uuid, error_code text, created_at timestamptz NOT NULL DEFAULT now(), finished_at timestamptz,
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,owner_id,idempotency_key),
 FOREIGN KEY(tenant_id,owner_id) REFERENCES users,
 CHECK(state IN ('queued','running','complete','failed','cancelled')));
CREATE INDEX IF NOT EXISTS sovereign_tasks_owner ON sovereign_tasks(tenant_id,owner_id,created_at DESC);

CREATE TABLE IF NOT EXISTS sovereign_records (
 tenant_id uuid NOT NULL, id uuid NOT NULL, owner_id uuid NOT NULL, kind text NOT NULL,
 envelope bytea, content_hash text NOT NULL, parents uuid[] NOT NULL DEFAULT '{}',
 consent_scopes text[] NOT NULL DEFAULT '{}', task_id uuid, generation uuid,
 state text NOT NULL DEFAULT 'active', created_at timestamptz NOT NULL DEFAULT now(), revoked_at timestamptz,
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,id,owner_id), FOREIGN KEY(tenant_id,owner_id) REFERENCES users,
 FOREIGN KEY(tenant_id,task_id) REFERENCES sovereign_tasks,
 CHECK(state IN ('staged','active','revoked')), CHECK(kind ~ '^[a-z][a-z0-9_.-]{0,79}$'),
 CHECK(array_length(parents,1) IS NULL OR array_length(parents,1)<=256));
CREATE INDEX IF NOT EXISTS sovereign_records_owner ON sovereign_records(tenant_id,owner_id,kind,created_at DESC) WHERE state='active';
CREATE INDEX IF NOT EXISTS sovereign_lineage ON sovereign_records USING gin(parents);
ALTER TABLE sovereign_records ADD COLUMN IF NOT EXISTS shared_parents uuid[] NOT NULL DEFAULT '{}';
ALTER TABLE sovereign_tasks ADD COLUMN IF NOT EXISTS shared_sources uuid[] NOT NULL DEFAULT '{}';
ALTER TABLE sovereign_tasks ADD COLUMN IF NOT EXISTS source_ids uuid[] NOT NULL DEFAULT '{}';

-- The only cross-owner content path. Explicitly selected fields are encrypted separately.
CREATE TABLE IF NOT EXISTS sovereign_contributions (
 tenant_id uuid NOT NULL, id uuid NOT NULL, owner_id uuid NOT NULL, scope text NOT NULL,
 record_id uuid NOT NULL, envelope bytea NOT NULL, consent_revision bigint NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), withdrawn_at timestamptz,
 PRIMARY KEY(tenant_id,id), FOREIGN KEY(tenant_id,record_id,owner_id) REFERENCES sovereign_records(tenant_id,id,owner_id),
 CHECK(scope IN ('shared_patterns','matching')));
ALTER TABLE sovereign_contributions ADD COLUMN IF NOT EXISTS expires_at timestamptz NOT NULL DEFAULT now()+interval '90 days';
CREATE INDEX IF NOT EXISTS sovereign_contributions_scope ON sovereign_contributions(tenant_id,scope) WHERE withdrawn_at IS NULL;
CREATE TABLE IF NOT EXISTS sovereign_matches (
 tenant_id uuid NOT NULL, id uuid NOT NULL, offer_a uuid NOT NULL, offer_b uuid NOT NULL,
 proposer uuid NOT NULL, summary_cipher bytea NOT NULL, accepted_a boolean NOT NULL DEFAULT false,
 accepted_b boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,offer_a,offer_b), CHECK(offer_a<offer_b),
 FOREIGN KEY(tenant_id,offer_a) REFERENCES sovereign_contributions(tenant_id,id),
 FOREIGN KEY(tenant_id,offer_b) REFERENCES sovereign_contributions(tenant_id,id));

CREATE TABLE IF NOT EXISTS sovereign_receipts (
 tenant_id uuid NOT NULL, id uuid NOT NULL, owner_id uuid NOT NULL, interaction_id uuid NOT NULL,
 receipt_cipher bytea NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,interaction_id),
 FOREIGN KEY(tenant_id,interaction_id,owner_id) REFERENCES interaction_logs(tenant_id,id,owner_id));

CREATE OR REPLACE FUNCTION revoke_sovereign_lineage(t uuid,u uuid,source uuid) RETURNS integer
LANGUAGE plpgsql SET search_path=skylee,public,pg_temp AS $$
DECLARE changed integer; affected_ids uuid[];
BEGIN
 WITH RECURSIVE affected(id) AS (
   SELECT source UNION SELECT child.id FROM affected a CROSS JOIN LATERAL (
     SELECT r.id FROM sovereign_records r WHERE r.tenant_id=t AND r.owner_id=u AND a.id=ANY(r.parents)
     UNION SELECT i.id FROM interaction_logs i WHERE i.tenant_id=t AND i.owner_id=u AND
       (i.parent_id=a.id OR a.id=ANY(i.sovereign_source_ids) OR EXISTS(SELECT 1 FROM interaction_files f WHERE f.tenant_id=t AND f.interaction_id=i.id AND f.file_id=a.id))
   ) child
 ) SELECT array_agg(id) INTO affected_ids FROM affected;
 UPDATE sovereign_records SET state='revoked',revoked_at=now(),envelope=NULL
 WHERE tenant_id=t AND owner_id=u AND id=ANY(affected_ids) AND state<>'revoked';
 GET DIAGNOSTICS changed=ROW_COUNT;
 UPDATE sovereign_tasks SET result_cipher=NULL,state='cancelled',error_code='source_withdrawn'
 WHERE tenant_id=t AND owner_id=u AND source_ids && affected_ids;
 UPDATE few_shot_examples SET status='revoked' WHERE tenant_id=t AND owner_id=u AND interaction_id=ANY(affected_ids);
 UPDATE semantic_cache SET expires_at=now() WHERE tenant_id=t AND owner_id=u;
 UPDATE inspection_grants SET revoked_at=now() WHERE tenant_id=t AND owner_id=u AND resource_id=ANY(affected_ids) AND revoked_at IS NULL;
 UPDATE sovereign_contributions s SET withdrawn_at=now() WHERE s.tenant_id=t AND s.owner_id=u AND s.withdrawn_at IS NULL
 AND s.record_id=ANY(affected_ids);
 RETURN changed;
END $$;
REVOKE ALL ON FUNCTION revoke_sovereign_lineage(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION revoke_sovereign_lineage(uuid,uuid,uuid) TO skylee_app,skylee_worker;
CREATE OR REPLACE FUNCTION source_revoked_v3() RETURNS trigger LANGUAGE plpgsql SET search_path=skylee,public,pg_temp AS $$
BEGIN
 IF OLD.deleted_at IS NULL AND NEW.deleted_at IS NOT NULL THEN
   PERFORM revoke_sovereign_lineage(NEW.tenant_id,NEW.owner_id,NEW.id);
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS source_revoked_v3 ON user_files;
CREATE TRIGGER source_revoked_v3 AFTER UPDATE OF deleted_at ON user_files FOR EACH ROW EXECUTE FUNCTION source_revoked_v3();
DROP TRIGGER IF EXISTS source_revoked_v3 ON interaction_logs;
CREATE TRIGGER source_revoked_v3 AFTER UPDATE OF deleted_at ON interaction_logs FOR EACH ROW EXECUTE FUNCTION source_revoked_v3();

CREATE OR REPLACE FUNCTION shared_revoked_v3() RETURNS trigger LANGUAGE plpgsql SET search_path=skylee,public,pg_temp AS $$
DECLARE r record;
BEGIN
 IF OLD.withdrawn_at IS NULL AND NEW.withdrawn_at IS NOT NULL THEN
   FOR r IN SELECT owner_id,id FROM sovereign_records WHERE tenant_id=NEW.tenant_id AND NEW.id=ANY(shared_parents) AND state<>'revoked' LOOP
     PERFORM revoke_sovereign_lineage(NEW.tenant_id,r.owner_id,r.id);
   END LOOP;
   UPDATE sovereign_tasks SET result_cipher=NULL,state='cancelled',error_code='shared_source_withdrawn'
     WHERE tenant_id=NEW.tenant_id AND NEW.id=ANY(shared_sources);
 END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS shared_revoked_v3 ON sovereign_contributions;
CREATE TRIGGER shared_revoked_v3 AFTER UPDATE OF withdrawn_at ON sovereign_contributions FOR EACH ROW EXECUTE FUNCTION shared_revoked_v3();

CREATE OR REPLACE FUNCTION sovereign_maintenance(max_age int) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=skylee,public,pg_temp AS $$
DECLARE r record;
BEGIN
 IF max_age<1 OR max_age>3650 THEN RAISE EXCEPTION 'invalid retention policy'; END IF;
 FOR r IN SELECT tenant_id,owner_id,id FROM sovereign_records WHERE state<>'revoked' AND created_at<now()-make_interval(days=>max_age) LOOP
   PERFORM revoke_sovereign_lineage(r.tenant_id,r.owner_id,r.id);
 END LOOP;
 UPDATE sovereign_contributions SET withdrawn_at=now() WHERE withdrawn_at IS NULL AND expires_at<=now();
 UPDATE sovereign_tasks t SET state='failed',error_code='lease_exhausted' FROM jobs j
 WHERE j.tenant_id=t.tenant_id AND j.resource_id=t.id AND j.kind='sovereign' AND j.status='dead' AND t.state IN ('queued','running');
 UPDATE sovereign_tasks SET payload_cipher=''::bytea,result_cipher=NULL,state='cancelled',error_code='retention_expired'
 WHERE created_at<now()-make_interval(days=>max_age) AND length(payload_cipher)>0;
END $$;
REVOKE ALL ON FUNCTION sovereign_maintenance(int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sovereign_maintenance(int) TO skylee_worker;
GRANT SELECT ON inspection_grants TO skylee_worker;
GRANT UPDATE(revoked_at) ON inspection_grants TO skylee_worker;

DO $$ DECLARE t text; BEGIN FOREACH t IN ARRAY ARRAY['sovereign_consents','sovereign_tasks','sovereign_records','sovereign_contributions','sovereign_matches','sovereign_receipts'] LOOP
 EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',t);
 IF NOT EXISTS(SELECT 1 FROM pg_policies WHERE schemaname='skylee' AND tablename=t AND policyname='tenant_scope') THEN
 EXECUTE format('CREATE POLICY tenant_scope ON %I USING (tenant_id=nullif(current_setting(''skylee.tenant'',true),'''')::uuid) WITH CHECK (tenant_id=nullif(current_setting(''skylee.tenant'',true),'''')::uuid)',t);
 END IF;
 EXECUTE format('GRANT SELECT,INSERT,UPDATE ON %I TO skylee_app,skylee_worker',t);
 END LOOP; END $$;
COMMIT;

-- V4 additive migration: cryptographic replay claims and threshold policy state.
-- Sensitive ciphertext packages remain in sovereign_records. No key/share is here.
BEGIN;
SET LOCAL search_path=skylee,public;
CREATE TABLE IF NOT EXISTS sovereign_crypto_claims (
 tenant_id uuid NOT NULL, owner_id uuid NOT NULL, namespace text NOT NULL,
 nonce uuid NOT NULL, digest text NOT NULL, record_id uuid NOT NULL,
 claimed_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,owner_id,namespace,nonce),
 FOREIGN KEY(tenant_id,record_id,owner_id) REFERENCES sovereign_records(tenant_id,id,owner_id),
 CHECK(namespace ~ '^[a-z][a-z0-9_.:-]{0,199}$'), CHECK(digest ~ '^[0-9a-f]{64}$'));

CREATE TABLE IF NOT EXISTS threshold_vaults (
 tenant_id uuid NOT NULL, owner_id uuid NOT NULL, id uuid NOT NULL,
 record_id uuid NOT NULL, package_sha256 text NOT NULL, consent_revision bigint NOT NULL,
 state text NOT NULL DEFAULT 'armed', revision bigint NOT NULL DEFAULT 1,
 not_before bigint NOT NULL, expires_at bigint NOT NULL, heartbeat_seconds integer NOT NULL,
 recovery_public_key text NOT NULL, release_authority_key text NOT NULL,
 release_cipher bytea, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,owner_id,id), UNIQUE(tenant_id,record_id),
 FOREIGN KEY(tenant_id,record_id,owner_id) REFERENCES sovereign_records(tenant_id,id,owner_id),
 CHECK(package_sha256 ~ '^[0-9a-f]{64}$'), CHECK(revision>0 AND consent_revision>0),
 CHECK(state IN ('armed','released','cancelled','expired')),
 CHECK(not_before>=1577836800 AND expires_at>not_before AND expires_at<=4102444800),
 CHECK(heartbeat_seconds BETWEEN 60 AND 2592000),
 CHECK(length(recovery_public_key) BETWEEN 43 AND 44 AND length(release_authority_key) BETWEEN 43 AND 44),
 CHECK((state='released')=(release_cipher IS NOT NULL)));
CREATE INDEX IF NOT EXISTS threshold_due ON threshold_vaults(not_before) WHERE state='armed';

-- Separate native cryptographic work from the general inference/ingestion lane.
CREATE OR REPLACE FUNCTION claim_job(worker_lane text) RETURNS SETOF jobs
LANGUAGE plpgsql SECURITY DEFINER SET search_path=skylee,public,pg_temp AS $$
BEGIN
 IF worker_lane NOT IN ('general','crypto') OR worker_lane IS NULL THEN
  RAISE EXCEPTION 'invalid worker lane';
 END IF;
 WITH dead AS (UPDATE jobs SET status='dead',error_code='lease_exhausted'
  WHERE status='running' AND lease_until<now() AND attempts>=max_attempts RETURNING tenant_id,kind,resource_id)
 UPDATE user_files f SET state='failed' FROM dead d WHERE d.kind='ingest'
  AND f.tenant_id=d.tenant_id AND f.id=d.resource_id AND f.state<>'deleted';
 RETURN QUERY
 WITH candidate AS (
  SELECT j.id FROM jobs j LEFT JOIN sovereign_tasks t ON t.tenant_id=j.tenant_id AND t.id=j.resource_id AND j.kind='sovereign'
  WHERE j.attempts<j.max_attempts AND ((j.status='queued' AND j.available_at<=now()) OR (j.status='running' AND j.lease_until<now()))
  AND CASE WHEN worker_lane='crypto' THEN coalesce(t.operation IN ('exchange.import_cohort','exchange.evaluate'),false)
      ELSE NOT coalesce(t.operation IN ('exchange.import_cohort','exchange.evaluate'),false) END
  ORDER BY j.available_at,j.id FOR UPDATE OF j SKIP LOCKED LIMIT 1)
 UPDATE jobs j SET status='running',attempts=j.attempts+1,lease_until=now()+interval '5 minutes',lease_token=gen_random_uuid()
 FROM candidate c WHERE j.id=c.id RETURNING j.*;
END $$;
REVOKE ALL ON FUNCTION claim_job(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_job(text) TO skylee_worker;
CREATE OR REPLACE FUNCTION claim_job() RETURNS SETOF jobs LANGUAGE sql SECURITY DEFINER
SET search_path=skylee,public,pg_temp AS $$ SELECT * FROM claim_job('general'); $$;

CREATE OR REPLACE FUNCTION threshold_monotonic_v4() RETURNS trigger
LANGUAGE plpgsql SET search_path=skylee,public,pg_temp AS $$
BEGIN
 IF OLD.state<>'armed' THEN RAISE EXCEPTION 'threshold policy is terminal'; END IF;
 IF NEW.revision<>OLD.revision+1 THEN RAISE EXCEPTION 'threshold revision must advance once'; END IF;
 IF (NEW.tenant_id,NEW.owner_id,NEW.id,NEW.record_id,NEW.package_sha256,NEW.consent_revision,
     NEW.expires_at,NEW.heartbeat_seconds,NEW.recovery_public_key,NEW.release_authority_key)
    IS DISTINCT FROM
    (OLD.tenant_id,OLD.owner_id,OLD.id,OLD.record_id,OLD.package_sha256,OLD.consent_revision,
     OLD.expires_at,OLD.heartbeat_seconds,OLD.recovery_public_key,OLD.release_authority_key)
 THEN RAISE EXCEPTION 'immutable threshold policy binding'; END IF;
 IF NEW.not_before<OLD.not_before THEN RAISE EXCEPTION 'heartbeat cannot shorten release delay'; END IF;
 IF NEW.state='armed' AND clock_timestamp()>=to_timestamp(OLD.not_before) THEN
  RAISE EXCEPTION 'heartbeat release window already open'; END IF;
 IF NEW.state='released' AND (clock_timestamp()<to_timestamp(OLD.not_before) OR clock_timestamp()>=to_timestamp(OLD.expires_at)) THEN
  RAISE EXCEPTION 'threshold release outside policy window'; END IF;
 IF NEW.state='expired' AND clock_timestamp()<to_timestamp(OLD.expires_at) THEN
  RAISE EXCEPTION 'threshold policy has not expired'; END IF;
 NEW.updated_at=clock_timestamp();
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS threshold_monotonic_v4 ON threshold_vaults;
CREATE TRIGGER threshold_monotonic_v4 BEFORE UPDATE ON threshold_vaults
FOR EACH ROW EXECUTE FUNCTION threshold_monotonic_v4();

DO $$ DECLARE table_name text; BEGIN
 FOREACH table_name IN ARRAY ARRAY['sovereign_crypto_claims','threshold_vaults'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',table_name);
  IF NOT EXISTS(SELECT 1 FROM pg_policies WHERE schemaname='skylee' AND tablename=table_name AND policyname='tenant_scope') THEN
   EXECUTE format('CREATE POLICY tenant_scope ON %I USING (tenant_id=nullif(current_setting(''skylee.tenant'',true),'''')::uuid) WITH CHECK (tenant_id=nullif(current_setting(''skylee.tenant'',true),'''')::uuid)',table_name);
  END IF;
 END LOOP;
END $$;
GRANT SELECT ON sovereign_crypto_claims,threshold_vaults TO skylee_app,skylee_worker;
GRANT INSERT ON sovereign_crypto_claims,threshold_vaults TO skylee_worker;
GRANT UPDATE(state,revision,not_before,release_cipher,updated_at) ON threshold_vaults TO skylee_worker;
-- Replay claims have no UPDATE/DELETE grant, including after source revocation.

CREATE OR REPLACE FUNCTION frontier_maintenance() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=skylee,public,pg_temp AS $$
DECLARE changed integer;
BEGIN
 UPDATE threshold_vaults v SET state=CASE WHEN v.expires_at<=extract(epoch FROM clock_timestamp())
   THEN 'expired' ELSE 'cancelled' END, revision=v.revision+1
 WHERE v.state='armed' AND (v.expires_at<=extract(epoch FROM clock_timestamp()) OR
   NOT EXISTS(SELECT 1 FROM sovereign_records r JOIN sovereign_consents c
     ON c.tenant_id=r.tenant_id AND c.owner_id=r.owner_id AND c.scope='memory'
     WHERE r.tenant_id=v.tenant_id AND r.owner_id=v.owner_id AND r.id=v.record_id
     AND r.state='active' AND c.enabled AND c.revision=v.consent_revision));
 GET DIAGNOSTICS changed=ROW_COUNT;
 RETURN changed;
END $$;
REVOKE ALL ON FUNCTION frontier_maintenance() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION frontier_maintenance() TO skylee_worker;
COMMIT;

-- V5: irreversible privacy spending and approval-bound external dispatch intents.
BEGIN;
SET LOCAL search_path=skylee,public;
CREATE TABLE IF NOT EXISTS assurance_dp_budgets (
 tenant_id uuid NOT NULL, owner_id uuid NOT NULL, dataset_id uuid NOT NULL,
 binding_sha256 text NOT NULL CHECK(binding_sha256 ~ '^[0-9a-f]{64}$'),
 budget_micros bigint NOT NULL CHECK(budget_micros BETWEEN 100000 AND 10000000),
 spent_micros bigint NOT NULL DEFAULT 0 CHECK(spent_micros>=0 AND spent_micros<=budget_micros),
 created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(tenant_id,owner_id,dataset_id),
 CONSTRAINT assurance_dp_owner_fk FOREIGN KEY(tenant_id,owner_id) REFERENCES users(tenant_id,id));
CREATE TABLE IF NOT EXISTS assurance_dp_members (
 tenant_id uuid NOT NULL, owner_id uuid NOT NULL, member_id uuid NOT NULL, dataset_id uuid NOT NULL,
 PRIMARY KEY(tenant_id,owner_id,member_id),
 FOREIGN KEY(tenant_id,owner_id,dataset_id) REFERENCES assurance_dp_budgets(tenant_id,owner_id,dataset_id));
CREATE TABLE IF NOT EXISTS assurance_dp_releases (
 tenant_id uuid NOT NULL, owner_id uuid NOT NULL, dataset_id uuid NOT NULL,
 query_sha256 text NOT NULL CHECK(query_sha256 ~ '^[0-9a-f]{64}$'),
 epsilon_micros bigint NOT NULL CHECK(epsilon_micros BETWEEN 100000 AND 2000000),
 record_id uuid NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,owner_id,dataset_id,query_sha256),
 FOREIGN KEY(tenant_id,owner_id,dataset_id) REFERENCES assurance_dp_budgets(tenant_id,owner_id,dataset_id),
 FOREIGN KEY(tenant_id,record_id,owner_id) REFERENCES sovereign_records(tenant_id,id,owner_id));
CREATE TABLE IF NOT EXISTS assurance_bounties (
 tenant_id uuid NOT NULL, owner_id uuid NOT NULL, id uuid NOT NULL, approval_id uuid NOT NULL,
 provider_id text NOT NULL, policy_sha256 text NOT NULL CHECK(policy_sha256 ~ '^[0-9a-f]{64}$'),
 request_sha256 text NOT NULL CHECK(request_sha256 ~ '^[0-9a-f]{64}$'), request_cipher bytea NOT NULL,
 receipt_key text NOT NULL CHECK(length(receipt_key)=44), max_amount_minor bigint NOT NULL CHECK(max_amount_minor>0),
 currency text NOT NULL CHECK(currency ~ '^[A-Z]{3}$'), approval_expires_at timestamptz NOT NULL,
 state text NOT NULL CHECK(state IN ('unknown','accepted','completed','rejected')),
 receipt_sequence bigint NOT NULL DEFAULT 0 CHECK(receipt_sequence>=0), receipt_sha256 text,
 receipt_record_id uuid, provider_receipt_id text, created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(tenant_id,owner_id,id),
 UNIQUE(tenant_id,owner_id,approval_id),
 CONSTRAINT assurance_bounty_receipt_state CHECK(
  (state='unknown' AND receipt_sequence=0 AND receipt_sha256 IS NULL AND receipt_record_id IS NULL AND provider_receipt_id IS NULL)
  OR (state IN ('accepted','completed','rejected') AND receipt_sequence>0 AND receipt_sha256 ~ '^[0-9a-f]{64}$'
      AND receipt_sha256 IS NOT NULL AND receipt_record_id IS NOT NULL AND provider_receipt_id ~ '^[A-Za-z0-9_.:-]{1,128}$'
      AND provider_receipt_id IS NOT NULL)),
 FOREIGN KEY(tenant_id,approval_id,owner_id) REFERENCES sovereign_records(tenant_id,id,owner_id),
 FOREIGN KEY(tenant_id,receipt_record_id,owner_id) REFERENCES sovereign_records(tenant_id,id,owner_id));
CREATE OR REPLACE FUNCTION assurance_budget_monotonic() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.tenant_id,NEW.owner_id,NEW.dataset_id,NEW.binding_sha256,NEW.budget_micros)
    IS DISTINCT FROM (OLD.tenant_id,OLD.owner_id,OLD.dataset_id,OLD.binding_sha256,OLD.budget_micros)
    OR NEW.spent_micros<OLD.spent_micros THEN RAISE EXCEPTION 'privacy accounting cannot reset'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS assurance_budget_guard ON assurance_dp_budgets;
CREATE TRIGGER assurance_budget_guard BEFORE UPDATE ON assurance_dp_budgets
 FOR EACH ROW EXECUTE FUNCTION assurance_budget_monotonic();
CREATE OR REPLACE FUNCTION assurance_bounty_monotonic() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.state IN ('completed','rejected') OR NEW.state='unknown' OR NEW.receipt_sequence<=OLD.receipt_sequence
  OR (NEW.tenant_id,NEW.owner_id,NEW.id,NEW.approval_id,NEW.provider_id,NEW.policy_sha256,
      NEW.request_sha256,NEW.request_cipher,NEW.receipt_key,NEW.max_amount_minor,NEW.currency,NEW.approval_expires_at)
   IS DISTINCT FROM (OLD.tenant_id,OLD.owner_id,OLD.id,OLD.approval_id,OLD.provider_id,OLD.policy_sha256,
      OLD.request_sha256,OLD.request_cipher,OLD.receipt_key,OLD.max_amount_minor,OLD.currency,OLD.approval_expires_at)
 THEN RAISE EXCEPTION 'external task state is immutable or stale'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS assurance_bounty_guard ON assurance_bounties;
CREATE TRIGGER assurance_bounty_guard BEFORE UPDATE ON assurance_bounties
 FOR EACH ROW EXECUTE FUNCTION assurance_bounty_monotonic();
-- Reapplying this additive migration also strengthens tables created by an
-- earlier working revision; existing invalid rows fail closed during validation.
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='assurance_dp_budgets'::regclass AND conname='assurance_dp_owner_fk') THEN
  ALTER TABLE assurance_dp_budgets ADD CONSTRAINT assurance_dp_owner_fk FOREIGN KEY(tenant_id,owner_id) REFERENCES users(tenant_id,id);
 END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='assurance_bounties'::regclass AND conname='assurance_bounty_receipt_state') THEN
  ALTER TABLE assurance_bounties ADD CONSTRAINT assurance_bounty_receipt_state CHECK(
   (state='unknown' AND receipt_sequence=0 AND receipt_sha256 IS NULL AND receipt_record_id IS NULL AND provider_receipt_id IS NULL)
   OR (state IN ('accepted','completed','rejected') AND receipt_sequence>0 AND receipt_sha256 ~ '^[0-9a-f]{64}$'
       AND receipt_sha256 IS NOT NULL AND receipt_record_id IS NOT NULL AND provider_receipt_id ~ '^[A-Za-z0-9_.:-]{1,128}$'
       AND provider_receipt_id IS NOT NULL));
 END IF;
END $$;
DO $$ DECLARE table_name text; BEGIN
 FOREACH table_name IN ARRAY ARRAY['assurance_dp_budgets','assurance_dp_members','assurance_dp_releases','assurance_bounties'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',table_name);
  IF NOT EXISTS(SELECT 1 FROM pg_policies WHERE schemaname='skylee' AND tablename=table_name AND policyname='tenant_scope') THEN
   EXECUTE format('CREATE POLICY tenant_scope ON %I USING (tenant_id=nullif(current_setting(''skylee.tenant'',true),'''')::uuid) WITH CHECK (tenant_id=nullif(current_setting(''skylee.tenant'',true),'''')::uuid)',table_name);
  END IF;
 END LOOP;
END $$;
GRANT SELECT ON assurance_dp_budgets,assurance_dp_members,assurance_dp_releases,assurance_bounties TO skylee_app,skylee_worker;
GRANT INSERT ON assurance_dp_budgets,assurance_dp_members,assurance_dp_releases,assurance_bounties TO skylee_worker;
GRANT UPDATE(spent_micros) ON assurance_dp_budgets TO skylee_worker;
GRANT UPDATE(state,receipt_sequence,receipt_sha256,receipt_record_id,provider_receipt_id,updated_at) ON assurance_bounties TO skylee_worker;
-- No DELETE or accounting-identity UPDATE grant: withdrawal never resets spent privacy or a dispatch intent.
COMMIT;

-- V5: encrypted virtual-credit market state plus immutable transition receipts.
BEGIN;
SET LOCAL search_path=skylee,public;
CREATE TABLE IF NOT EXISTS discovery_markets (
 tenant_id uuid NOT NULL, owner_id uuid NOT NULL, id uuid NOT NULL,
 record_id uuid NOT NULL, latest_record_id uuid NOT NULL, definition_sha256 text NOT NULL,
 consent_revision bigint NOT NULL, revision bigint NOT NULL DEFAULT 1,
 status text NOT NULL DEFAULT 'open', closes_at timestamptz NOT NULL,
 state_cipher bytea, state_sha256 text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,owner_id,id),
 FOREIGN KEY(tenant_id,record_id,owner_id) REFERENCES sovereign_records(tenant_id,id,owner_id),
 FOREIGN KEY(tenant_id,latest_record_id,owner_id) REFERENCES sovereign_records(tenant_id,id,owner_id),
 CHECK(revision BETWEEN 1 AND 503), CHECK(consent_revision>0), CHECK(status IN ('open','resolved','retired')),
 CHECK(status<>'open' OR revision<=501), CHECK((status='retired')=(state_cipher IS NULL)),
 CHECK(definition_sha256 ~ '^[0-9a-f]{64}$'), CHECK(state_sha256 ~ '^[0-9a-f]{64}$'),
 CHECK(state_cipher IS NULL OR octet_length(state_cipher) BETWEEN 1 AND 262144));
CREATE INDEX IF NOT EXISTS discovery_markets_owner_recent ON discovery_markets(tenant_id,owner_id,created_at DESC);
CREATE TABLE IF NOT EXISTS discovery_market_events (
 tenant_id uuid NOT NULL, owner_id uuid NOT NULL, market_id uuid NOT NULL,
 revision bigint NOT NULL, record_id uuid NOT NULL, state_sha256 text NOT NULL,
 action text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,owner_id,market_id,revision),
 FOREIGN KEY(tenant_id,owner_id,market_id) REFERENCES discovery_markets(tenant_id,owner_id,id),
 FOREIGN KEY(tenant_id,record_id,owner_id) REFERENCES sovereign_records(tenant_id,id,owner_id),
 CHECK(revision BETWEEN 1 AND 502), CHECK(state_sha256 ~ '^[0-9a-f]{64}$'),
 CHECK(action IN ('opened','traded','resolved')));

CREATE OR REPLACE FUNCTION discovery_market_monotonic_v5() RETURNS trigger
LANGUAGE plpgsql SET search_path=skylee,public,pg_temp AS $$
BEGIN
 IF OLD.status='retired' OR OLD.status='resolved' AND NEW.status<>'retired' THEN RAISE EXCEPTION 'market is terminal'; END IF;
 IF NEW.revision<>OLD.revision+1 OR NEW.status<>'retired' AND NEW.latest_record_id=OLD.latest_record_id THEN
  RAISE EXCEPTION 'market revision must advance with a fresh receipt'; END IF;
 IF (NEW.tenant_id,NEW.owner_id,NEW.id,NEW.record_id,NEW.definition_sha256,NEW.consent_revision,NEW.closes_at,NEW.created_at)
   IS DISTINCT FROM (OLD.tenant_id,OLD.owner_id,OLD.id,OLD.record_id,OLD.definition_sha256,OLD.consent_revision,OLD.closes_at,OLD.created_at)
 THEN RAISE EXCEPTION 'market policy binding is immutable'; END IF;
 IF NEW.status='open' AND clock_timestamp()>=OLD.closes_at THEN RAISE EXCEPTION 'market is closed'; END IF;
 IF NEW.status='resolved' AND clock_timestamp()<OLD.closes_at THEN RAISE EXCEPTION 'resolution is premature'; END IF;
 IF NEW.status='retired' AND (NEW.latest_record_id<>OLD.latest_record_id OR NEW.state_sha256<>OLD.state_sha256) THEN
  RAISE EXCEPTION 'retirement preserves committed state identity'; END IF;
 NEW.updated_at=clock_timestamp();
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS discovery_market_monotonic_v5 ON discovery_markets;
CREATE TRIGGER discovery_market_monotonic_v5 BEFORE UPDATE ON discovery_markets
FOR EACH ROW EXECUTE FUNCTION discovery_market_monotonic_v5();

DO $$ DECLARE table_name text; BEGIN
 FOREACH table_name IN ARRAY ARRAY['discovery_markets','discovery_market_events'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',table_name);
  IF NOT EXISTS(SELECT 1 FROM pg_policies WHERE schemaname='skylee' AND tablename=table_name AND policyname='tenant_scope') THEN
   EXECUTE format('CREATE POLICY tenant_scope ON %I USING (tenant_id=nullif(current_setting(''skylee.tenant'',true),'''')::uuid) WITH CHECK (tenant_id=nullif(current_setting(''skylee.tenant'',true),'''')::uuid)',table_name);
  END IF;
 END LOOP;
END $$;
GRANT SELECT ON discovery_markets,discovery_market_events TO skylee_app,skylee_worker;
GRANT INSERT ON discovery_markets,discovery_market_events TO skylee_worker;
GRANT UPDATE(revision,status,state_cipher,state_sha256,latest_record_id,updated_at) ON discovery_markets TO skylee_worker;

CREATE OR REPLACE FUNCTION discovery_maintenance() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path=skylee,public,pg_temp AS $$
DECLARE changed integer;
BEGIN
 UPDATE discovery_markets m SET status='retired',state_cipher=NULL,revision=m.revision+1
 WHERE m.status<>'retired' AND (
  NOT EXISTS(SELECT 1 FROM sovereign_records r WHERE r.tenant_id=m.tenant_id AND r.owner_id=m.owner_id AND r.id=m.record_id AND r.state='active')
  OR NOT EXISTS(SELECT 1 FROM sovereign_records r WHERE r.tenant_id=m.tenant_id AND r.owner_id=m.owner_id AND r.id=m.latest_record_id AND r.state='active')
  OR NOT EXISTS(SELECT 1 FROM sovereign_consents c WHERE c.tenant_id=m.tenant_id AND c.owner_id=m.owner_id AND c.scope='memory' AND c.enabled AND c.revision=m.consent_revision));
 GET DIAGNOSTICS changed=ROW_COUNT;
 RETURN changed;
END $$;
REVOKE ALL ON FUNCTION discovery_maintenance() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION discovery_maintenance() TO skylee_worker;
COMMIT;

-- V6: finite noncash royalty budgets and append-only credit journals.
BEGIN;
SET LOCAL search_path=skylee,public;
CREATE TABLE IF NOT EXISTS horizon_credit_pools (
 tenant_id uuid NOT NULL, owner_id uuid NOT NULL, id uuid NOT NULL,
 policy_sha256 text NOT NULL CHECK(policy_sha256 ~ '^[0-9a-f]{64}$'),
 budget_credits bigint NOT NULL CHECK(budget_credits BETWEEN 1 AND 1000000000),
 spent_credits bigint NOT NULL DEFAULT 0 CHECK(spent_credits BETWEEN 0 AND budget_credits),
 expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,owner_id,id), FOREIGN KEY(tenant_id,owner_id) REFERENCES users(tenant_id,id));

CREATE TABLE IF NOT EXISTS horizon_credit_settlements (
 tenant_id uuid NOT NULL, owner_id uuid NOT NULL, id uuid NOT NULL,
 pool_id uuid NOT NULL, outcome_id uuid NOT NULL, attribution_id uuid NOT NULL, record_id uuid NOT NULL,
 credits bigint NOT NULL CHECK(credits BETWEEN 1 AND 1000000), created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,owner_id,id), UNIQUE(tenant_id,owner_id,outcome_id),
 FOREIGN KEY(tenant_id,owner_id,pool_id) REFERENCES horizon_credit_pools(tenant_id,owner_id,id),
 FOREIGN KEY(tenant_id,outcome_id,owner_id) REFERENCES sovereign_records(tenant_id,id,owner_id),
 FOREIGN KEY(tenant_id,attribution_id,owner_id) REFERENCES sovereign_records(tenant_id,id,owner_id),
 FOREIGN KEY(tenant_id,record_id,owner_id) REFERENCES sovereign_records(tenant_id,id,owner_id));

CREATE TABLE IF NOT EXISTS horizon_credit_entries (
 tenant_id uuid NOT NULL, payer_id uuid NOT NULL, journal_id uuid NOT NULL, contribution_id uuid NOT NULL,
 beneficiary_id uuid NOT NULL, credits bigint NOT NULL CHECK(credits BETWEEN 1 AND 1000000),
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,journal_id,contribution_id),
 FOREIGN KEY(tenant_id,payer_id,journal_id) REFERENCES horizon_credit_settlements(tenant_id,owner_id,id),
 FOREIGN KEY(tenant_id,beneficiary_id) REFERENCES users(tenant_id,id));
CREATE INDEX IF NOT EXISTS horizon_credit_beneficiary ON horizon_credit_entries(tenant_id,beneficiary_id,created_at DESC);

CREATE OR REPLACE FUNCTION horizon_credit_pool_monotonic() RETURNS trigger
LANGUAGE plpgsql SET search_path=skylee,public,pg_temp AS $$
BEGIN
 IF (NEW.tenant_id,NEW.owner_id,NEW.id,NEW.policy_sha256,NEW.budget_credits,NEW.expires_at,NEW.created_at)
    IS DISTINCT FROM (OLD.tenant_id,OLD.owner_id,OLD.id,OLD.policy_sha256,OLD.budget_credits,OLD.expires_at,OLD.created_at)
    OR NEW.spent_credits<=OLD.spent_credits THEN RAISE EXCEPTION 'credit policy is immutable and spending must advance'; END IF;
 IF clock_timestamp()>=OLD.expires_at THEN RAISE EXCEPTION 'credit pool expired'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS horizon_credit_pool_monotonic ON horizon_credit_pools;
CREATE TRIGGER horizon_credit_pool_monotonic BEFORE UPDATE ON horizon_credit_pools
 FOR EACH ROW EXECUTE FUNCTION horizon_credit_pool_monotonic();

CREATE OR REPLACE FUNCTION horizon_credit_conservation() RETURNS trigger
LANGUAGE plpgsql SET search_path=skylee,public,pg_temp AS $$
DECLARE journal uuid; units bigint; total bigint;
BEGIN
 IF TG_TABLE_NAME='horizon_credit_settlements' THEN journal=NEW.id; ELSE journal=NEW.journal_id; END IF;
 SELECT credits INTO units FROM horizon_credit_settlements WHERE tenant_id=NEW.tenant_id AND id=journal;
 SELECT coalesce(sum(credits),0) INTO total FROM horizon_credit_entries WHERE tenant_id=NEW.tenant_id AND journal_id=journal;
 IF units IS NULL OR total<>units THEN RAISE EXCEPTION 'credit journal does not conserve units'; END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS horizon_credit_conservation ON horizon_credit_settlements;
CREATE CONSTRAINT TRIGGER horizon_credit_conservation AFTER INSERT ON horizon_credit_settlements
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION horizon_credit_conservation();
DROP TRIGGER IF EXISTS horizon_credit_conservation ON horizon_credit_entries;
CREATE CONSTRAINT TRIGGER horizon_credit_conservation AFTER INSERT ON horizon_credit_entries
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION horizon_credit_conservation();

CREATE OR REPLACE FUNCTION horizon_pool_conservation() RETURNS trigger
LANGUAGE plpgsql SET search_path=skylee,public,pg_temp AS $$
DECLARE pool uuid; spent bigint; total bigint;
BEGIN
 IF TG_TABLE_NAME='horizon_credit_pools' THEN pool=NEW.id; ELSE pool=NEW.pool_id; END IF;
 SELECT spent_credits INTO spent FROM horizon_credit_pools WHERE tenant_id=NEW.tenant_id AND owner_id=NEW.owner_id AND id=pool;
 SELECT coalesce(sum(credits),0) INTO total FROM horizon_credit_settlements WHERE tenant_id=NEW.tenant_id AND owner_id=NEW.owner_id AND pool_id=pool;
 IF spent IS NULL OR total<>spent THEN RAISE EXCEPTION 'credit pool spending must equal its committed journals'; END IF;
 RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS horizon_pool_conservation ON horizon_credit_pools;
CREATE CONSTRAINT TRIGGER horizon_pool_conservation AFTER INSERT OR UPDATE ON horizon_credit_pools
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION horizon_pool_conservation();
DROP TRIGGER IF EXISTS horizon_pool_conservation ON horizon_credit_settlements;
CREATE CONSTRAINT TRIGGER horizon_pool_conservation AFTER INSERT ON horizon_credit_settlements
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION horizon_pool_conservation();

DO $$ DECLARE table_name text; BEGIN
 FOREACH table_name IN ARRAY ARRAY['horizon_credit_pools','horizon_credit_settlements','horizon_credit_entries'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',table_name);
  IF NOT EXISTS(SELECT 1 FROM pg_policies WHERE schemaname='skylee' AND tablename=table_name AND policyname='tenant_scope') THEN
   EXECUTE format('CREATE POLICY tenant_scope ON %I USING (tenant_id=nullif(current_setting(''skylee.tenant'',true),'''')::uuid) WITH CHECK (tenant_id=nullif(current_setting(''skylee.tenant'',true),'''')::uuid)',table_name);
  END IF;
 END LOOP;
END $$;
GRANT SELECT ON horizon_credit_pools,horizon_credit_settlements,horizon_credit_entries TO skylee_app,skylee_worker;
GRANT INSERT ON horizon_credit_pools,horizon_credit_settlements,horizon_credit_entries TO skylee_worker;
GRANT UPDATE(spent_credits) ON horizon_credit_pools TO skylee_worker;
COMMIT;

