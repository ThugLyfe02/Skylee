\set ON_ERROR_STOP on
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
\ir audit_schema.sql
\ir telemetry_schema.sql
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

\ir intelligence_schema.sql

\ir sovereign_schema.sql
\ir frontier_schema.sql
\ir assurance_schema.sql
\ir discovery_schema.sql
\ir horizon_schema.sql
