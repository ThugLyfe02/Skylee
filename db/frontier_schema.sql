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
