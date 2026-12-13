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
