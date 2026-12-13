BEGIN;
SET LOCAL search_path=skylee,public,pg_temp;
DO $$ BEGIN
 IF current_database() NOT LIKE '%\_test' ESCAPE '\' THEN RAISE EXCEPTION 'Disposable *_test database required'; END IF;
 IF 'skylee.users'::regclass::oid < 16384 THEN RAISE EXCEPTION 'Single-user bootstrap OIDs cannot exercise representative RLS'; END IF;
END $$;
INSERT INTO tenants(id) VALUES('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid),('4be1304d-a39f-4b21-a776-af7e2ba734c3'::uuid);
INSERT INTO users(tenant_id,id) VALUES('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid),('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'e9e1d0d6-6ce8-480a-b728-1b81299c7733'::uuid),('4be1304d-a39f-4b21-a776-af7e2ba734c3'::uuid,'7b172242-f267-4b1b-9bdf-cab3ee870964'::uuid);
INSERT INTO sovereign_tasks(tenant_id,id,owner_id,operation,payload_cipher,request_hash,idempotency_key,consent_snapshot,state,generation)
VALUES('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'9f4faae2-83bc-4ae4-a74d-562e9e340081'::uuid,'8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid,'intelligence.analyze','x'::bytea,repeat('0',64),gen_random_uuid(),'{}','running','ff872af0-ffb6-4009-9f38-fd23977632dd'::uuid);
INSERT INTO sovereign_records(tenant_id,id,owner_id,kind,envelope,content_hash,parents,state,task_id,generation)
VALUES('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'5b6c8803-9427-4b96-a600-e5db9a38762b'::uuid,'8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid,'intelligence.analysis',decode(repeat('00',500),'hex'),repeat('0',64),'{}','active',NULL,NULL),
('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'c301bade-7a7e-44b6-9a0d-78a7ee7ca932'::uuid,'8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid,'intelligence.analysis','abc'::bytea,repeat('1',64),'{}','staged','9f4faae2-83bc-4ae4-a74d-562e9e340081'::uuid,'ff872af0-ffb6-4009-9f38-fd23977632dd'::uuid),
('4be1304d-a39f-4b21-a776-af7e2ba734c3'::uuid,'5b6c8803-9427-4b96-a600-e5db9a38762b'::uuid,'7b172242-f267-4b1b-9bdf-cab3ee870964'::uuid,'intelligence.analysis','secret'::bytea,repeat('2',64),'{}','active',NULL,NULL);
INSERT INTO user_files(tenant_id,id,owner_id,filename_cipher,mime_type,size_bytes,object_key,sha256,key_ref,state)
VALUES('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'9eebd301-8a12-438f-a3e3-7310b72a82eb'::uuid,'8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid,'name'::bytea,'text/plain',50,'review-a-'||'9eebd301-8a12-438f-a3e3-7310b72a82eb'::uuid::text,repeat('a',64),'synthetic','ready'),
('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'e9c9dd84-0a48-48eb-a61a-a6819722081c'::uuid,'8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid,'empty'::bytea,'text/plain',0,'review-empty-'||'9eebd301-8a12-438f-a3e3-7310b72a82eb'::uuid::text,repeat('b',64),'synthetic','ready'),
('4be1304d-a39f-4b21-a776-af7e2ba734c3'::uuid,'9eebd301-8a12-438f-a3e3-7310b72a82eb'::uuid,'7b172242-f267-4b1b-9bdf-cab3ee870964'::uuid,'foreign'::bytea,'text/plain',999,'review-b-'||'9eebd301-8a12-438f-a3e3-7310b72a82eb'::uuid::text,repeat('c',64),'synthetic','ready');
INSERT INTO document_pages(tenant_id,file_id,owner_id,page,parsed_cipher,parser,key_ref)
VALUES('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'9eebd301-8a12-438f-a3e3-7310b72a82eb'::uuid,'8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid,1,'ab'::bytea,'synthetic','synthetic'),
('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'9eebd301-8a12-438f-a3e3-7310b72a82eb'::uuid,'8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid,2,'cde'::bytea,'synthetic','synthetic'),
('4be1304d-a39f-4b21-a776-af7e2ba734c3'::uuid,'9eebd301-8a12-438f-a3e3-7310b72a82eb'::uuid,'7b172242-f267-4b1b-9bdf-cab3ee870964'::uuid,1,decode(repeat('00',999),'hex'),'synthetic','synthetic');
INSERT INTO conversations(tenant_id,id,owner_id) VALUES('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'939cb4fa-94eb-4388-874b-b3ed44dcf2f4'::uuid,'8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid);
INSERT INTO interaction_logs(tenant_id,id,owner_id,conversation_id,raw_cipher,key_ref,state,prompt_version)
VALUES('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'ff732d4c-f299-4ba5-ba16-ddcdd81a7245'::uuid,'8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid,'939cb4fa-94eb-4388-874b-b3ed44dcf2f4'::uuid,'raw'::bytea,'synthetic','complete','synthetic');
INSERT INTO interaction_logs(tenant_id,id,owner_id,conversation_id,parent_id,raw_cipher,response_cipher,compiled_cipher,pii_cipher,key_ref,state,prompt_version,sovereign_source_ids)
VALUES('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'6507a48c-5864-4a0a-9236-41826b4af88b'::uuid,'8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid,'939cb4fa-94eb-4388-874b-b3ed44dcf2f4'::uuid,'ff732d4c-f299-4ba5-ba16-ddcdd81a7245'::uuid,'raw'::bytea,'text'::bytea,'whole'::bytea,'pi'::bytea,'synthetic','complete','synthetic',ARRAY['5b6c8803-9427-4b96-a600-e5db9a38762b'::uuid]),
('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'c4ff3763-f57f-4985-bbff-d913cc5f9a1d'::uuid,'8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid,'939cb4fa-94eb-4388-874b-b3ed44dcf2f4'::uuid,NULL,'raw'::bytea,NULL,NULL,NULL,'synthetic','accepted','synthetic','{}');
INSERT INTO interaction_files VALUES('8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid,'6507a48c-5864-4a0a-9236-41826b4af88b'::uuid,'9eebd301-8a12-438f-a3e3-7310b72a82eb'::uuid,'8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid);
SET LOCAL ROLE skylee_app;
SELECT set_config('skylee.tenant','8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid::text,true);
DO $$ BEGIN
 IF current_user<>'skylee_app' OR current_setting('is_superuser')<>'off' OR NOT row_security_active('skylee.sovereign_records') THEN RAISE EXCEPTION 'Restricted-role RLS not active'; END IF;
IF NOT (SELECT count(*)=1 AND min(encrypted_bytes)=500 FROM (SELECT id,kind,parents,created_at,content_hash,
            octet_length(envelope) AS encrypted_bytes FROM sovereign_records
            WHERE tenant_id='8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid AND owner_id='8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid AND id='5b6c8803-9427-4b96-a600-e5db9a38762b'::uuid
            AND (state='active' OR (state='staged' AND task_id=NULL::uuid AND generation=NULL::uuid))) checked) THEN RAISE EXCEPTION 'Exact encrypted record length failed'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT id,kind,parents,created_at,content_hash,
            octet_length(envelope) AS encrypted_bytes FROM sovereign_records
            WHERE tenant_id='8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid AND owner_id='e9e1d0d6-6ce8-480a-b728-1b81299c7733'::uuid AND id='5b6c8803-9427-4b96-a600-e5db9a38762b'::uuid
            AND (state='active' OR (state='staged' AND task_id=NULL::uuid AND generation=NULL::uuid))) checked) THEN RAISE EXCEPTION 'Wrong owner descriptor leaked'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT id,kind,parents,created_at,content_hash,
            octet_length(envelope) AS encrypted_bytes FROM sovereign_records
            WHERE tenant_id='4be1304d-a39f-4b21-a776-af7e2ba734c3'::uuid AND owner_id='7b172242-f267-4b1b-9bdf-cab3ee870964'::uuid AND id='5b6c8803-9427-4b96-a600-e5db9a38762b'::uuid
            AND (state='active' OR (state='staged' AND task_id=NULL::uuid AND generation=NULL::uuid))) checked) THEN RAISE EXCEPTION 'RLS allowed foreign parameter scope'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT id,kind,parents,created_at,content_hash,
            octet_length(envelope) AS encrypted_bytes FROM sovereign_records
            WHERE tenant_id='8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid AND owner_id='8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid AND id='c301bade-7a7e-44b6-9a0d-78a7ee7ca932'::uuid
            AND (state='active' OR (state='staged' AND task_id=NULL::uuid AND generation=NULL::uuid))) checked) THEN RAISE EXCEPTION 'Staged output escaped current workflow'; END IF;
IF NOT (SELECT count(*)=1 FROM (SELECT id,kind,parents,created_at,content_hash,
            octet_length(envelope) AS encrypted_bytes FROM sovereign_records
            WHERE tenant_id='8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid AND owner_id='8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid AND id='c301bade-7a7e-44b6-9a0d-78a7ee7ca932'::uuid
            AND (state='active' OR (state='staged' AND task_id='9f4faae2-83bc-4ae4-a74d-562e9e340081'::uuid AND generation='ff872af0-ffb6-4009-9f38-fd23977632dd'::uuid))) checked) THEN RAISE EXCEPTION 'Current staged generation was denied'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT id,kind,parents,created_at,content_hash,
            octet_length(envelope) AS encrypted_bytes FROM sovereign_records
            WHERE tenant_id='8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid AND owner_id='8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid AND id='c301bade-7a7e-44b6-9a0d-78a7ee7ca932'::uuid
            AND (state='active' OR (state='staged' AND task_id='9f4faae2-83bc-4ae4-a74d-562e9e340081'::uuid AND generation='b47da9a7-387c-4971-a4ba-da1c9300525d'::uuid))) checked) THEN RAISE EXCEPTION 'Stale generation read succeeded'; END IF;
IF NOT (SELECT count(*)=1 AND min(parsed_encrypted_bytes)=5 AND min(pg_typeof(parsed_encrypted_bytes)::text)='bigint' FROM (SELECT f.id,f.state,f.mime_type,f.size_bytes,f.sha256,f.created_at,
                (SELECT coalesce(sum(octet_length(p.parsed_cipher)),0) FROM document_pages p
                 WHERE p.tenant_id=f.tenant_id AND p.owner_id=f.owner_id AND p.file_id=f.id) AS parsed_encrypted_bytes
                FROM user_files f WHERE f.tenant_id='8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid AND f.owner_id='8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid AND f.id='9eebd301-8a12-438f-a3e3-7310b72a82eb'::uuid AND f.deleted_at IS NULL) checked) THEN RAISE EXCEPTION 'Parsed byte aggregation leaked scope or wrong numeric type'; END IF;
IF NOT (SELECT count(*)=1 AND min(parsed_encrypted_bytes)=0 FROM (SELECT f.id,f.state,f.mime_type,f.size_bytes,f.sha256,f.created_at,
                (SELECT coalesce(sum(octet_length(p.parsed_cipher)),0) FROM document_pages p
                 WHERE p.tenant_id=f.tenant_id AND p.owner_id=f.owner_id AND p.file_id=f.id) AS parsed_encrypted_bytes
                FROM user_files f WHERE f.tenant_id='8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid AND f.owner_id='8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid AND f.id='e9c9dd84-0a48-48eb-a61a-a6819722081c'::uuid AND f.deleted_at IS NULL) checked) THEN RAISE EXCEPTION 'Empty parsed file sum must be integer zero'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT f.id,f.state,f.mime_type,f.size_bytes,f.sha256,f.created_at,
                (SELECT coalesce(sum(octet_length(p.parsed_cipher)),0) FROM document_pages p
                 WHERE p.tenant_id=f.tenant_id AND p.owner_id=f.owner_id AND p.file_id=f.id) AS parsed_encrypted_bytes
                FROM user_files f WHERE f.tenant_id='8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid AND f.owner_id='e9e1d0d6-6ce8-480a-b728-1b81299c7733'::uuid AND f.id='9eebd301-8a12-438f-a3e3-7310b72a82eb'::uuid AND f.deleted_at IS NULL) checked) THEN RAISE EXCEPTION 'Wrong owner file descriptor leaked'; END IF;
IF NOT (SELECT count(*)=1 AND min(encrypted_bytes)=14 AND min(conversation_id::text)='939cb4fa-94eb-4388-874b-b3ed44dcf2f4'::uuid::text FROM (SELECT id,parent_id,conversation_id,sovereign_source_ids,created_at,
                coalesce(octet_length(raw_cipher),0)+coalesce(octet_length(response_cipher),0)+
                coalesce(octet_length(compiled_cipher),0)+coalesce(octet_length(pii_cipher),0) AS encrypted_bytes
                FROM interaction_logs WHERE tenant_id='8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid AND owner_id='8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid AND id='6507a48c-5864-4a0a-9236-41826b4af88b'::uuid
                AND state='complete' AND deleted_at IS NULL) checked) THEN RAISE EXCEPTION 'Interaction total or actual conversation failed'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT id,parent_id,conversation_id,sovereign_source_ids,created_at,
                coalesce(octet_length(raw_cipher),0)+coalesce(octet_length(response_cipher),0)+
                coalesce(octet_length(compiled_cipher),0)+coalesce(octet_length(pii_cipher),0) AS encrypted_bytes
                FROM interaction_logs WHERE tenant_id='8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid AND owner_id='8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid AND id='c4ff3763-f57f-4985-bbff-d913cc5f9a1d'::uuid
                AND state='complete' AND deleted_at IS NULL) checked) THEN RAISE EXCEPTION 'Incomplete interaction exposed descriptor'; END IF;
IF NOT (SELECT count(*)=1 AND min(file_id::text)='9eebd301-8a12-438f-a3e3-7310b72a82eb'::uuid::text FROM (SELECT file_id FROM interaction_files WHERE tenant_id='8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid AND owner_id='8d760fb7-8279-4632-8af5-95d38edd15bc'::uuid AND interaction_id='6507a48c-5864-4a0a-9236-41826b4af88b'::uuid) checked) THEN RAISE EXCEPTION 'Attached source scope failed'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT file_id FROM interaction_files WHERE tenant_id='8587241b-9e6f-4d13-9571-bd067ed73bf1'::uuid AND owner_id='e9e1d0d6-6ce8-480a-b728-1b81299c7733'::uuid AND interaction_id='6507a48c-5864-4a0a-9236-41826b4af88b'::uuid) checked) THEN RAISE EXCEPTION 'Wrong owner attachment leaked'; END IF;
END $$;
SELECT 'SKYLEE_V31_DESCRIPTOR_CHECKS_PASSED:13' AS review_result;
ROLLBACK;
