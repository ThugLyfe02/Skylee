SET search_path=skylee,public;
WITH checked AS (
 SELECT tenant_id,seq,prev_hash,event_hash,
        lag(event_hash,1,decode(repeat('00',32),'hex')) OVER(PARTITION BY tenant_id ORDER BY seq) expected_prev,
        row_number() OVER(PARTITION BY tenant_id ORDER BY seq) expected_seq,
        digest(prev_hash||convert_to(jsonb_build_array(tenant_id,seq,actor_id,event_type,resource_id,metadata,to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))::text,'UTF8'),'sha256') expected_hash
 FROM platform_audit_events
), tail AS (SELECT DISTINCT ON(tenant_id) tenant_id,seq,event_hash FROM checked ORDER BY tenant_id,seq DESC)
SELECT 'event' AS violation,tenant_id,seq FROM checked WHERE prev_hash<>expected_prev OR event_hash<>expected_hash OR seq<>expected_seq
UNION ALL SELECT 'head',h.tenant_id,h.last_seq FROM audit_heads h LEFT JOIN tail t ON t.tenant_id=h.tenant_id WHERE h.last_seq IS DISTINCT FROM t.seq OR h.last_hash IS DISTINCT FROM t.event_hash;
-- An empty result indicates current internal consistency, not proof against a privileged ledger rewrite.
