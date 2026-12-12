BEGIN;
SET LOCAL search_path=skylee,public,pg_temp;
DO $$ BEGIN
 IF current_database() NOT LIKE '%\_test' ESCAPE '\' THEN RAISE EXCEPTION 'Disposable *_test database required'; END IF;
 IF 'skylee.users'::regclass::oid < 16384 THEN RAISE EXCEPTION 'Single-user bootstrap OIDs cannot exercise representative RLS'; END IF;
END $$;
INSERT INTO tenants(id) VALUES('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid),('1f73d864-58a2-487d-b56f-f8ee6916ebf8'::uuid);
INSERT INTO users(tenant_id,id) VALUES('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid),('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'7b4c9071-d34b-412f-9e7f-626369f61cdb'::uuid),('1f73d864-58a2-487d-b56f-f8ee6916ebf8'::uuid,'75fc05c0-8391-41d1-b6e3-04d1fc36de40'::uuid);
INSERT INTO sovereign_tasks(tenant_id,id,owner_id,operation,payload_cipher,request_hash,idempotency_key,consent_snapshot,state,generation)
VALUES('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'1cb1155b-69c1-42f3-91c3-0ab540170eeb'::uuid,'9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid,'intelligence.analyze','x'::bytea,repeat('0',64),gen_random_uuid(),'{}','running','2c2e0c75-ff3c-4ca4-af2c-ff0cedbecc73'::uuid);
INSERT INTO sovereign_records(tenant_id,id,owner_id,kind,envelope,content_hash,parents,state,task_id,generation)
VALUES('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'4b39b1fb-0127-403c-a52d-cee4081b9a00'::uuid,'9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid,'intelligence.analysis',decode(repeat('00',500),'hex'),repeat('0',64),'{}','active',NULL,NULL),
('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'ca28570d-1798-4d7e-8dfb-a0c4485a4580'::uuid,'9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid,'intelligence.analysis','abc'::bytea,repeat('1',64),'{}','staged','1cb1155b-69c1-42f3-91c3-0ab540170eeb'::uuid,'2c2e0c75-ff3c-4ca4-af2c-ff0cedbecc73'::uuid),
('1f73d864-58a2-487d-b56f-f8ee6916ebf8'::uuid,'4b39b1fb-0127-403c-a52d-cee4081b9a00'::uuid,'75fc05c0-8391-41d1-b6e3-04d1fc36de40'::uuid,'intelligence.analysis','secret'::bytea,repeat('2',64),'{}','active',NULL,NULL);
INSERT INTO user_files(tenant_id,id,owner_id,filename_cipher,mime_type,size_bytes,object_key,sha256,key_ref,state)
VALUES('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'657c1fbb-a98b-4030-b082-483494efcafc'::uuid,'9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid,'name'::bytea,'text/plain',50,'review-a-'||'657c1fbb-a98b-4030-b082-483494efcafc'::uuid::text,repeat('a',64),'synthetic','ready'),
('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'d0e23fd1-bd4b-4a89-8f4a-9ebe242f4b29'::uuid,'9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid,'empty'::bytea,'text/plain',0,'review-empty-'||'657c1fbb-a98b-4030-b082-483494efcafc'::uuid::text,repeat('b',64),'synthetic','ready'),
('1f73d864-58a2-487d-b56f-f8ee6916ebf8'::uuid,'657c1fbb-a98b-4030-b082-483494efcafc'::uuid,'75fc05c0-8391-41d1-b6e3-04d1fc36de40'::uuid,'foreign'::bytea,'text/plain',999,'review-b-'||'657c1fbb-a98b-4030-b082-483494efcafc'::uuid::text,repeat('c',64),'synthetic','ready');
INSERT INTO document_pages(tenant_id,file_id,owner_id,page,parsed_cipher,parser,key_ref)
VALUES('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'657c1fbb-a98b-4030-b082-483494efcafc'::uuid,'9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid,1,'ab'::bytea,'synthetic','synthetic'),
('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'657c1fbb-a98b-4030-b082-483494efcafc'::uuid,'9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid,2,'cde'::bytea,'synthetic','synthetic'),
('1f73d864-58a2-487d-b56f-f8ee6916ebf8'::uuid,'657c1fbb-a98b-4030-b082-483494efcafc'::uuid,'75fc05c0-8391-41d1-b6e3-04d1fc36de40'::uuid,1,decode(repeat('00',999),'hex'),'synthetic','synthetic');
INSERT INTO conversations(tenant_id,id,owner_id) VALUES('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'29379756-dfa7-4342-bd0e-921aac0116b2'::uuid,'9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid);
INSERT INTO interaction_logs(tenant_id,id,owner_id,conversation_id,raw_cipher,key_ref,state,prompt_version)
VALUES('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'6e055967-5670-41f0-9a77-0defd8be1931'::uuid,'9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid,'29379756-dfa7-4342-bd0e-921aac0116b2'::uuid,'raw'::bytea,'synthetic','complete','synthetic');
INSERT INTO interaction_logs(tenant_id,id,owner_id,conversation_id,parent_id,raw_cipher,response_cipher,compiled_cipher,pii_cipher,key_ref,state,prompt_version,sovereign_source_ids)
VALUES('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'149dcadf-2177-465a-93e3-d6ee46b2c299'::uuid,'9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid,'29379756-dfa7-4342-bd0e-921aac0116b2'::uuid,'6e055967-5670-41f0-9a77-0defd8be1931'::uuid,'raw'::bytea,'text'::bytea,'whole'::bytea,'pi'::bytea,'synthetic','complete','synthetic',ARRAY['4b39b1fb-0127-403c-a52d-cee4081b9a00'::uuid]),
('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'77434ad7-dc63-4cb0-bb64-c5b2d04d8994'::uuid,'9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid,'29379756-dfa7-4342-bd0e-921aac0116b2'::uuid,NULL,'raw'::bytea,NULL,NULL,NULL,'synthetic','accepted','synthetic','{}');
INSERT INTO interaction_files VALUES('12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid,'149dcadf-2177-465a-93e3-d6ee46b2c299'::uuid,'657c1fbb-a98b-4030-b082-483494efcafc'::uuid,'9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid);
SET LOCAL ROLE skylee_app;
SELECT set_config('skylee.tenant','12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid::text,true);
DO $$ BEGIN
 IF current_user<>'skylee_app' OR current_setting('is_superuser')<>'off' OR NOT row_security_active('skylee.sovereign_records') THEN RAISE EXCEPTION 'Restricted-role RLS not active'; END IF;
IF NOT (SELECT count(*)=1 AND min(encrypted_bytes)=500 FROM (SELECT id,kind,parents,created_at,content_hash,
            octet_length(envelope) AS encrypted_bytes FROM sovereign_records
            WHERE tenant_id='12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid AND owner_id='9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid AND id='4b39b1fb-0127-403c-a52d-cee4081b9a00'::uuid
            AND (state='active' OR (state='staged' AND task_id=NULL::uuid AND generation=NULL::uuid))) checked) THEN RAISE EXCEPTION 'Exact encrypted record length failed'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT id,kind,parents,created_at,content_hash,
            octet_length(envelope) AS encrypted_bytes FROM sovereign_records
            WHERE tenant_id='12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid AND owner_id='7b4c9071-d34b-412f-9e7f-626369f61cdb'::uuid AND id='4b39b1fb-0127-403c-a52d-cee4081b9a00'::uuid
            AND (state='active' OR (state='staged' AND task_id=NULL::uuid AND generation=NULL::uuid))) checked) THEN RAISE EXCEPTION 'Wrong owner descriptor leaked'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT id,kind,parents,created_at,content_hash,
            octet_length(envelope) AS encrypted_bytes FROM sovereign_records
            WHERE tenant_id='1f73d864-58a2-487d-b56f-f8ee6916ebf8'::uuid AND owner_id='75fc05c0-8391-41d1-b6e3-04d1fc36de40'::uuid AND id='4b39b1fb-0127-403c-a52d-cee4081b9a00'::uuid
            AND (state='active' OR (state='staged' AND task_id=NULL::uuid AND generation=NULL::uuid))) checked) THEN RAISE EXCEPTION 'RLS allowed foreign parameter scope'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT id,kind,parents,created_at,content_hash,
            octet_length(envelope) AS encrypted_bytes FROM sovereign_records
            WHERE tenant_id='12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid AND owner_id='9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid AND id='ca28570d-1798-4d7e-8dfb-a0c4485a4580'::uuid
            AND (state='active' OR (state='staged' AND task_id=NULL::uuid AND generation=NULL::uuid))) checked) THEN RAISE EXCEPTION 'Staged output escaped current workflow'; END IF;
IF NOT (SELECT count(*)=1 FROM (SELECT id,kind,parents,created_at,content_hash,
            octet_length(envelope) AS encrypted_bytes FROM sovereign_records
            WHERE tenant_id='12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid AND owner_id='9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid AND id='ca28570d-1798-4d7e-8dfb-a0c4485a4580'::uuid
            AND (state='active' OR (state='staged' AND task_id='1cb1155b-69c1-42f3-91c3-0ab540170eeb'::uuid AND generation='2c2e0c75-ff3c-4ca4-af2c-ff0cedbecc73'::uuid))) checked) THEN RAISE EXCEPTION 'Current staged generation was denied'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT id,kind,parents,created_at,content_hash,
            octet_length(envelope) AS encrypted_bytes FROM sovereign_records
            WHERE tenant_id='12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid AND owner_id='9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid AND id='ca28570d-1798-4d7e-8dfb-a0c4485a4580'::uuid
            AND (state='active' OR (state='staged' AND task_id='1cb1155b-69c1-42f3-91c3-0ab540170eeb'::uuid AND generation='da61ffa0-42bf-45a0-84dd-a731847a7239'::uuid))) checked) THEN RAISE EXCEPTION 'Stale generation read succeeded'; END IF;
IF NOT (SELECT count(*)=1 AND min(parsed_encrypted_bytes)=5 AND min(pg_typeof(parsed_encrypted_bytes)::text)='bigint' FROM (SELECT f.id,f.state,f.mime_type,f.size_bytes,f.sha256,f.created_at,
                (SELECT coalesce(sum(octet_length(p.parsed_cipher)),0) FROM document_pages p
                 WHERE p.tenant_id=f.tenant_id AND p.owner_id=f.owner_id AND p.file_id=f.id) AS parsed_encrypted_bytes
                FROM user_files f WHERE f.tenant_id='12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid AND f.owner_id='9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid AND f.id='657c1fbb-a98b-4030-b082-483494efcafc'::uuid AND f.deleted_at IS NULL) checked) THEN RAISE EXCEPTION 'Parsed byte aggregation leaked scope or wrong numeric type'; END IF;
IF NOT (SELECT count(*)=1 AND min(parsed_encrypted_bytes)=0 FROM (SELECT f.id,f.state,f.mime_type,f.size_bytes,f.sha256,f.created_at,
                (SELECT coalesce(sum(octet_length(p.parsed_cipher)),0) FROM document_pages p
                 WHERE p.tenant_id=f.tenant_id AND p.owner_id=f.owner_id AND p.file_id=f.id) AS parsed_encrypted_bytes
                FROM user_files f WHERE f.tenant_id='12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid AND f.owner_id='9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid AND f.id='d0e23fd1-bd4b-4a89-8f4a-9ebe242f4b29'::uuid AND f.deleted_at IS NULL) checked) THEN RAISE EXCEPTION 'Empty parsed file sum must be integer zero'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT f.id,f.state,f.mime_type,f.size_bytes,f.sha256,f.created_at,
                (SELECT coalesce(sum(octet_length(p.parsed_cipher)),0) FROM document_pages p
                 WHERE p.tenant_id=f.tenant_id AND p.owner_id=f.owner_id AND p.file_id=f.id) AS parsed_encrypted_bytes
                FROM user_files f WHERE f.tenant_id='12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid AND f.owner_id='7b4c9071-d34b-412f-9e7f-626369f61cdb'::uuid AND f.id='657c1fbb-a98b-4030-b082-483494efcafc'::uuid AND f.deleted_at IS NULL) checked) THEN RAISE EXCEPTION 'Wrong owner file descriptor leaked'; END IF;
IF NOT (SELECT count(*)=1 AND min(encrypted_bytes)=14 AND min(conversation_id::text)='29379756-dfa7-4342-bd0e-921aac0116b2'::uuid::text FROM (SELECT id,parent_id,conversation_id,sovereign_source_ids,created_at,
                coalesce(octet_length(raw_cipher),0)+coalesce(octet_length(response_cipher),0)+
                coalesce(octet_length(compiled_cipher),0)+coalesce(octet_length(pii_cipher),0) AS encrypted_bytes
                FROM interaction_logs WHERE tenant_id='12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid AND owner_id='9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid AND id='149dcadf-2177-465a-93e3-d6ee46b2c299'::uuid
                AND state='complete' AND deleted_at IS NULL) checked) THEN RAISE EXCEPTION 'Interaction total or actual conversation failed'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT id,parent_id,conversation_id,sovereign_source_ids,created_at,
                coalesce(octet_length(raw_cipher),0)+coalesce(octet_length(response_cipher),0)+
                coalesce(octet_length(compiled_cipher),0)+coalesce(octet_length(pii_cipher),0) AS encrypted_bytes
                FROM interaction_logs WHERE tenant_id='12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid AND owner_id='9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid AND id='77434ad7-dc63-4cb0-bb64-c5b2d04d8994'::uuid
                AND state='complete' AND deleted_at IS NULL) checked) THEN RAISE EXCEPTION 'Incomplete interaction exposed descriptor'; END IF;
IF NOT (SELECT count(*)=1 AND min(file_id::text)='657c1fbb-a98b-4030-b082-483494efcafc'::uuid::text FROM (SELECT file_id FROM interaction_files WHERE tenant_id='12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid AND owner_id='9536ab3b-4c1a-4774-8e66-d3e1d8e07854'::uuid AND interaction_id='149dcadf-2177-465a-93e3-d6ee46b2c299'::uuid) checked) THEN RAISE EXCEPTION 'Attached source scope failed'; END IF;
IF NOT (SELECT count(*)=0 FROM (SELECT file_id FROM interaction_files WHERE tenant_id='12f86175-ec9a-4a9a-a9b8-175928eb9882'::uuid AND owner_id='7b4c9071-d34b-412f-9e7f-626369f61cdb'::uuid AND interaction_id='149dcadf-2177-465a-93e3-d6ee46b2c299'::uuid) checked) THEN RAISE EXCEPTION 'Wrong owner attachment leaked'; END IF;
END $$;
SELECT 'SKYLEE_V31_DESCRIPTOR_CHECKS_PASSED:13' AS review_result;
ROLLBACK;
