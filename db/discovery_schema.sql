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
