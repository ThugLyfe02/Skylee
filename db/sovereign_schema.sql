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
