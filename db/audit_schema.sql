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
