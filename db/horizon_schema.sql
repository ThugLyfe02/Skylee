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
