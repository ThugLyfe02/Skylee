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
