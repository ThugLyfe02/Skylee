SET search_path=skylee,public;
PREPARE horizon_statement_0 AS SELECT coalesce(sum(credits),0)::bigint AS earned, count(*) AS awards FROM horizon_credit_entries WHERE tenant_id=$1 AND beneficiary_id=$2;
PREPARE horizon_statement_1 AS INSERT INTO horizon_credit_pools(tenant_id,owner_id,id,policy_sha256,budget_credits,expires_at)
        VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(tenant_id,owner_id,id) DO NOTHING;
PREPARE horizon_statement_2 AS SELECT * FROM horizon_credit_pools WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 FOR UPDATE;
PREPARE horizon_statement_3 AS SELECT id,record_id FROM horizon_credit_settlements WHERE tenant_id=$1 AND owner_id=$2 AND outcome_id=$3;
PREPARE horizon_statement_4 AS UPDATE horizon_credit_pools SET spent_credits=spent_credits+$4
        WHERE tenant_id=$1 AND owner_id=$2 AND id=$3 AND spent_credits+$4<=budget_credits
          AND expires_at>clock_timestamp() RETURNING spent_credits;
PREPARE horizon_statement_5 AS INSERT INTO horizon_credit_settlements(tenant_id,owner_id,id,pool_id,outcome_id,attribution_id,record_id,credits)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8);
PREPARE horizon_statement_6 AS SELECT s.owner_id,s.expires_at FROM sovereign_contributions s
            JOIN sovereign_consents c ON (c.tenant_id,c.owner_id,c.scope)=(s.tenant_id,s.owner_id,s.scope)
            JOIN sovereign_records r ON (r.tenant_id,r.id)=(s.tenant_id,s.record_id)
            WHERE s.tenant_id=$1 AND s.id=$2 AND s.scope='shared_patterns' AND s.withdrawn_at IS NULL
              AND s.expires_at>clock_timestamp() AND c.enabled AND c.revision=s.consent_revision
              AND r.state='active' FOR SHARE OF s,c,r;
PREPARE horizon_statement_7 AS INSERT INTO horizon_credit_entries(tenant_id,payer_id,journal_id,contribution_id,beneficiary_id,credits)
            VALUES($1,$2,$3,$4,$5,$6);

BEGIN;
SET search_path=skylee,public;
CREATE TEMP TABLE horizon_checks(name text PRIMARY KEY);
CREATE FUNCTION pg_temp.horizon_true(label text,value boolean) RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN IF value IS NOT TRUE THEN RAISE EXCEPTION 'V6 assertion failed: %',label; END IF;
 INSERT INTO pg_temp.horizon_checks VALUES(label); END $$;
CREATE FUNCTION pg_temp.horizon_rejects(label text,statement text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE rejected boolean=false;
BEGIN BEGIN EXECUTE statement; EXCEPTION WHEN OTHERS THEN rejected=true; END;
 PERFORM pg_temp.horizon_true(label,rejected); END $$;
INSERT INTO tenants(id) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47'),('feaa88f1-6629-4499-bd53-c0fb839c88a5');
INSERT INTO users(tenant_id,id) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0'),('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','2f406bc9-0b60-4c43-8af3-4853967d6729'),('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','98757de9-c59f-4e59-852d-abcd06012fe5'),('feaa88f1-6629-4499-bd53-c0fb839c88a5','100825c5-20aa-44aa-a5fc-61ae3d48a1b0');
INSERT INTO sovereign_records(tenant_id,id,owner_id,kind,envelope,content_hash) VALUES ('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','648efc9b-02d0-4eb2-92e0-cc8678af3d34','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','intelligence.analysis','\x01',repeat('a',64)),('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','90370e61-046d-41d1-91f5-34cd274141ab','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','intelligence.analysis','\x01',repeat('a',64)),('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','167a7ef8-347d-4527-a7b8-faf6fe7b8578','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','intelligence.analysis','\x01',repeat('a',64)),('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','0a6d9953-63ae-48aa-bce7-0d81e9e02e80','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','intelligence.analysis','\x01',repeat('a',64)),('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','3865eaa1-99d8-4ba9-84e6-eb0caed42871','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','intelligence.analysis','\x01',repeat('a',64)),('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','66afecfc-4f20-4635-a904-b4f62b9dbe56','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','intelligence.analysis','\x01',repeat('a',64));
SELECT set_config('skylee.tenant','b8ee1353-c4f5-4889-ae55-4a9b8bedfe47',true);
SELECT pg_temp.horizon_true('app_cannot_fund_pool',NOT has_table_privilege('skylee_app','horizon_credit_pools','INSERT'));
SELECT pg_temp.horizon_true('app_cannot_settle',NOT has_table_privilege('skylee_app','horizon_credit_settlements','INSERT'));
SELECT pg_temp.horizon_true('app_cannot_award',NOT has_table_privilege('skylee_app','horizon_credit_entries','INSERT'));
SELECT pg_temp.horizon_true('worker_can_spend_only',has_column_privilege('skylee_worker','horizon_credit_pools','spent_credits','UPDATE') AND NOT has_column_privilege('skylee_worker','horizon_credit_pools','budget_credits','UPDATE'));
SELECT pg_temp.horizon_true('worker_cannot_delete_pool',NOT has_table_privilege('skylee_worker','horizon_credit_pools','DELETE'));
SELECT pg_temp.horizon_true('settlements_append_only',NOT has_table_privilege('skylee_worker','horizon_credit_settlements','UPDATE') AND NOT has_table_privilege('skylee_worker','horizon_credit_settlements','DELETE'));
SELECT pg_temp.horizon_true('entries_append_only',NOT has_table_privilege('skylee_worker','horizon_credit_entries','UPDATE') AND NOT has_table_privilege('skylee_worker','horizon_credit_entries','DELETE'));
SELECT pg_temp.horizon_true('four_conservation_triggers_deferred',(SELECT count(*)=4 FROM pg_trigger WHERE tgname IN ('horizon_credit_conservation','horizon_pool_conservation') AND tgdeferrable AND tginitdeferred AND NOT tgisinternal));
SET ROLE skylee_worker;
INSERT INTO horizon_credit_pools(tenant_id,owner_id,id,policy_sha256,budget_credits,expires_at)
 VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','475aba7c-cb33-4b45-a48d-65aa99acbc5a',repeat('b',64),100,clock_timestamp()+interval '1 hour'),
 ('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','98757de9-c59f-4e59-852d-abcd06012fe5','975d3963-3cde-4e5d-b1eb-e28ad333f475',repeat('c',64),100,clock_timestamp()+interval '1 hour'),
 ('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','09a0bef3-011a-4548-b5b1-d3727fefa6b7',repeat('d',64),100,clock_timestamp()-interval '1 minute');
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.horizon_true('new_pool_has_zero_spending',(SELECT spent_credits=0 FROM horizon_credit_pools WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'));
SELECT pg_temp.horizon_rejects('pool_without_owner_denied',$q$INSERT INTO horizon_credit_pools(tenant_id,owner_id,id,policy_sha256,budget_credits,expires_at) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','9f689bca-5b15-449c-88d1-6029596323b1','bad5facb-d4b8-41a9-81cc-17ada1684c1e',repeat('b',64),100,clock_timestamp()+interval '1 hour')$q$);
SELECT pg_temp.horizon_rejects('worker_cannot_raise_budget',$q$UPDATE horizon_credit_pools SET budget_credits=1000 WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'$q$);
SELECT pg_temp.horizon_rejects('worker_cannot_change_policy',$q$UPDATE horizon_credit_pools SET policy_sha256=repeat('f',64) WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'$q$);
SELECT pg_temp.horizon_rejects('empty_spending_update_denied',$q$UPDATE horizon_credit_pools SET spent_credits=0 WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'$q$);
SELECT pg_temp.horizon_rejects('unpaired_spend_rejected_at_constraint_check',$q$UPDATE horizon_credit_pools SET spent_credits=10 WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'; SET CONSTRAINTS ALL IMMEDIATE;$q$);
SELECT pg_temp.horizon_true('unpaired_spend_rolled_back',(SELECT spent_credits=0 FROM horizon_credit_pools WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'));
SELECT pg_temp.horizon_rejects('journal_without_pool_spend_denied',$q$INSERT INTO horizon_credit_settlements(tenant_id,owner_id,id,pool_id,outcome_id,attribution_id,record_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','1c33829e-bc32-4fa4-befe-1e1e72ccafcc','475aba7c-cb33-4b45-a48d-65aa99acbc5a','0a6d9953-63ae-48aa-bce7-0d81e9e02e80','3865eaa1-99d8-4ba9-84e6-eb0caed42871','66afecfc-4f20-4635-a904-b4f62b9dbe56',10); INSERT INTO horizon_credit_entries(tenant_id,payer_id,journal_id,contribution_id,beneficiary_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','1c33829e-bc32-4fa4-befe-1e1e72ccafcc','87604aa5-cb06-4250-b28b-09b89d229da3','2f406bc9-0b60-4c43-8af3-4853967d6729',10); SET CONSTRAINTS ALL IMMEDIATE;$q$);
SELECT pg_temp.horizon_rejects('pool_journal_amount_mismatch_denied',$q$UPDATE horizon_credit_pools SET spent_credits=20 WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'; INSERT INTO horizon_credit_settlements(tenant_id,owner_id,id,pool_id,outcome_id,attribution_id,record_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','b1de6cde-fb64-4703-8534-e25369deab85','475aba7c-cb33-4b45-a48d-65aa99acbc5a','0a6d9953-63ae-48aa-bce7-0d81e9e02e80','3865eaa1-99d8-4ba9-84e6-eb0caed42871','66afecfc-4f20-4635-a904-b4f62b9dbe56',10); INSERT INTO horizon_credit_entries(tenant_id,payer_id,journal_id,contribution_id,beneficiary_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','b1de6cde-fb64-4703-8534-e25369deab85','87604aa5-cb06-4250-b28b-09b89d229da3','2f406bc9-0b60-4c43-8af3-4853967d6729',10); SET CONSTRAINTS ALL IMMEDIATE;$q$);
SELECT pg_temp.horizon_rejects('journal_deficit_denied',$q$UPDATE horizon_credit_pools SET spent_credits=10 WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'; INSERT INTO horizon_credit_settlements(tenant_id,owner_id,id,pool_id,outcome_id,attribution_id,record_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','8d8417de-38a1-4223-a82e-205211a5703c','475aba7c-cb33-4b45-a48d-65aa99acbc5a','0a6d9953-63ae-48aa-bce7-0d81e9e02e80','3865eaa1-99d8-4ba9-84e6-eb0caed42871','66afecfc-4f20-4635-a904-b4f62b9dbe56',10); INSERT INTO horizon_credit_entries(tenant_id,payer_id,journal_id,contribution_id,beneficiary_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','8d8417de-38a1-4223-a82e-205211a5703c','87604aa5-cb06-4250-b28b-09b89d229da3','2f406bc9-0b60-4c43-8af3-4853967d6729',9); SET CONSTRAINTS ALL IMMEDIATE;$q$);
SELECT pg_temp.horizon_rejects('journal_excess_denied',$q$UPDATE horizon_credit_pools SET spent_credits=10 WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'; INSERT INTO horizon_credit_settlements(tenant_id,owner_id,id,pool_id,outcome_id,attribution_id,record_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','d39178d7-26f6-420e-9505-90f7e6f98a99','475aba7c-cb33-4b45-a48d-65aa99acbc5a','0a6d9953-63ae-48aa-bce7-0d81e9e02e80','3865eaa1-99d8-4ba9-84e6-eb0caed42871','66afecfc-4f20-4635-a904-b4f62b9dbe56',10); INSERT INTO horizon_credit_entries(tenant_id,payer_id,journal_id,contribution_id,beneficiary_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','d39178d7-26f6-420e-9505-90f7e6f98a99','87604aa5-cb06-4250-b28b-09b89d229da3','2f406bc9-0b60-4c43-8af3-4853967d6729',11); SET CONSTRAINTS ALL IMMEDIATE;$q$);
SELECT pg_temp.horizon_rejects('journal_without_entries_denied',$q$UPDATE horizon_credit_pools SET spent_credits=10 WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'; INSERT INTO horizon_credit_settlements(tenant_id,owner_id,id,pool_id,outcome_id,attribution_id,record_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','8143f134-39fc-4efa-9248-dff8347df6d5','475aba7c-cb33-4b45-a48d-65aa99acbc5a','0a6d9953-63ae-48aa-bce7-0d81e9e02e80','3865eaa1-99d8-4ba9-84e6-eb0caed42871','66afecfc-4f20-4635-a904-b4f62b9dbe56',10); SET CONSTRAINTS ALL IMMEDIATE;$q$);
SELECT pg_temp.horizon_true('failed_journals_left_no_spending',(SELECT spent_credits=0 FROM horizon_credit_pools WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'));
SELECT pg_temp.horizon_true('failed_journals_left_no_entries',(SELECT count(*)=0 FROM horizon_credit_entries WHERE tenant_id='b8ee1353-c4f5-4889-ae55-4a9b8bedfe47'));
SELECT pg_temp.horizon_rejects('outcome_owner_composite_fk_denied',$q$INSERT INTO horizon_credit_settlements(tenant_id,owner_id,id,pool_id,outcome_id,attribution_id,record_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','98757de9-c59f-4e59-852d-abcd06012fe5','50ea0507-ab55-4d34-815d-979e0ec3af77','975d3963-3cde-4e5d-b1eb-e28ad333f475','0a6d9953-63ae-48aa-bce7-0d81e9e02e80','3865eaa1-99d8-4ba9-84e6-eb0caed42871','66afecfc-4f20-4635-a904-b4f62b9dbe56',10);$q$);
SELECT pg_temp.horizon_rejects('expired_pool_cannot_spend',$q$UPDATE horizon_credit_pools SET spent_credits=10 WHERE id='09a0bef3-011a-4548-b5b1-d3727fefa6b7'$q$);
UPDATE horizon_credit_pools SET spent_credits=60 WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a';
INSERT INTO horizon_credit_settlements(tenant_id,owner_id,id,pool_id,outcome_id,attribution_id,record_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','6b5828a3-2397-4691-a44f-c0874b3960a2','475aba7c-cb33-4b45-a48d-65aa99acbc5a','648efc9b-02d0-4eb2-92e0-cc8678af3d34','3865eaa1-99d8-4ba9-84e6-eb0caed42871','66afecfc-4f20-4635-a904-b4f62b9dbe56',60);
INSERT INTO horizon_credit_entries(tenant_id,payer_id,journal_id,contribution_id,beneficiary_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','6b5828a3-2397-4691-a44f-c0874b3960a2','87604aa5-cb06-4250-b28b-09b89d229da3','2f406bc9-0b60-4c43-8af3-4853967d6729',40);
INSERT INTO horizon_credit_entries(tenant_id,payer_id,journal_id,contribution_id,beneficiary_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','6b5828a3-2397-4691-a44f-c0874b3960a2','74e4bd39-4034-4d98-8aa7-27f0bedd1e88','2f406bc9-0b60-4c43-8af3-4853967d6729',20);
SET CONSTRAINTS ALL IMMEDIATE;
SET CONSTRAINTS ALL DEFERRED;
SELECT pg_temp.horizon_true('valid_journal_conserves_credits',(SELECT credits=60 FROM horizon_credit_settlements WHERE id='6b5828a3-2397-4691-a44f-c0874b3960a2') AND (SELECT sum(credits)=60 FROM horizon_credit_entries WHERE journal_id='6b5828a3-2397-4691-a44f-c0874b3960a2') AND (SELECT spent_credits=60 FROM horizon_credit_pools WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'));
SELECT pg_temp.horizon_rejects('pool_cannot_refund',$q$UPDATE horizon_credit_pools SET spent_credits=59 WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'$q$);
SELECT pg_temp.horizon_rejects('pool_cannot_overspend',$q$UPDATE horizon_credit_pools SET spent_credits=101 WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'$q$);
SELECT pg_temp.horizon_rejects('same_outcome_cannot_be_rewarded_twice',$q$INSERT INTO horizon_credit_settlements(tenant_id,owner_id,id,pool_id,outcome_id,attribution_id,record_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','df8a7324-fda0-44fe-a964-250a44108d7a','475aba7c-cb33-4b45-a48d-65aa99acbc5a','648efc9b-02d0-4eb2-92e0-cc8678af3d34','3865eaa1-99d8-4ba9-84e6-eb0caed42871','66afecfc-4f20-4635-a904-b4f62b9dbe56',10);$q$);
SELECT pg_temp.horizon_rejects('journal_entry_cannot_duplicate',$q$INSERT INTO horizon_credit_entries(tenant_id,payer_id,journal_id,contribution_id,beneficiary_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','6b5828a3-2397-4691-a44f-c0874b3960a2','87604aa5-cb06-4250-b28b-09b89d229da3','2f406bc9-0b60-4c43-8af3-4853967d6729',40);$q$);
SELECT pg_temp.horizon_rejects('unknown_beneficiary_denied',$q$INSERT INTO horizon_credit_entries(tenant_id,payer_id,journal_id,contribution_id,beneficiary_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','6b5828a3-2397-4691-a44f-c0874b3960a2','2aa5fa9f-ecb0-4158-946d-48108e17f593','a8229139-9501-4f4d-a64d-90d58e2ded51',1);$q$);
SELECT pg_temp.horizon_rejects('wrong_payer_journal_fk_denied',$q$INSERT INTO horizon_credit_entries(tenant_id,payer_id,journal_id,contribution_id,beneficiary_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','98757de9-c59f-4e59-852d-abcd06012fe5','6b5828a3-2397-4691-a44f-c0874b3960a2','5619d68e-76f6-4b36-8089-5dca035c555d','2f406bc9-0b60-4c43-8af3-4853967d6729',1);$q$);
SELECT pg_temp.horizon_rejects('worker_cannot_rewrite_entry',$q$UPDATE horizon_credit_entries SET credits=100 WHERE journal_id='6b5828a3-2397-4691-a44f-c0874b3960a2'$q$);
SELECT pg_temp.horizon_rejects('worker_cannot_delete_entry',$q$DELETE FROM horizon_credit_entries WHERE journal_id='6b5828a3-2397-4691-a44f-c0874b3960a2'$q$);
SELECT pg_temp.horizon_rejects('worker_cannot_rewrite_settlement',$q$UPDATE horizon_credit_settlements SET credits=100 WHERE id='6b5828a3-2397-4691-a44f-c0874b3960a2'$q$);
SELECT pg_temp.horizon_rejects('worker_cannot_delete_settlement',$q$DELETE FROM horizon_credit_settlements WHERE id='6b5828a3-2397-4691-a44f-c0874b3960a2'$q$);
SELECT set_config('skylee.tenant','feaa88f1-6629-4499-bd53-c0fb839c88a5',true);
SELECT pg_temp.horizon_true('foreign_pools_hidden',(SELECT count(*)=0 FROM horizon_credit_pools WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'));
SELECT pg_temp.horizon_true('foreign_journals_hidden',(SELECT count(*)=0 FROM horizon_credit_settlements WHERE id='6b5828a3-2397-4691-a44f-c0874b3960a2'));
SELECT pg_temp.horizon_true('foreign_entries_hidden',(SELECT count(*)=0 FROM horizon_credit_entries WHERE journal_id='6b5828a3-2397-4691-a44f-c0874b3960a2'));
SELECT pg_temp.horizon_rejects('foreign_tenant_insert_denied',$q$INSERT INTO horizon_credit_pools(tenant_id,owner_id,id,policy_sha256,budget_credits,expires_at) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','f96d4ddf-6c17-41c1-825c-d743e3714cf7',repeat('b',64),100,clock_timestamp()+interval '1 hour')$q$);
RESET ROLE;
SELECT set_config('skylee.tenant','b8ee1353-c4f5-4889-ae55-4a9b8bedfe47',true);
SELECT pg_temp.horizon_rejects('pool_trigger_preserves_policy_even_for_owner',$q$UPDATE horizon_credit_pools SET budget_credits=1000,spent_credits=61 WHERE id='475aba7c-cb33-4b45-a48d-65aa99acbc5a'$q$);
SET ROLE skylee_app;
SELECT pg_temp.horizon_rejects('app_pool_write_rejected',$q$INSERT INTO horizon_credit_pools(tenant_id,owner_id,id,policy_sha256,budget_credits,expires_at) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','d90a7cfa-f8f3-4b68-9bb3-c23a16b9ec62',repeat('b',64),100,clock_timestamp()+interval '1 hour')$q$);
SELECT pg_temp.horizon_rejects('app_journal_write_rejected',$q$INSERT INTO horizon_credit_settlements(tenant_id,owner_id,id,pool_id,outcome_id,attribution_id,record_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','3b14f6e4-97c9-463a-876d-e9b9f4bc62e0','475aba7c-cb33-4b45-a48d-65aa99acbc5a','0a6d9953-63ae-48aa-bce7-0d81e9e02e80','3865eaa1-99d8-4ba9-84e6-eb0caed42871','66afecfc-4f20-4635-a904-b4f62b9dbe56',10);$q$);
SELECT pg_temp.horizon_rejects('app_entry_write_rejected',$q$INSERT INTO horizon_credit_entries(tenant_id,payer_id,journal_id,contribution_id,beneficiary_id,credits) VALUES('b8ee1353-c4f5-4889-ae55-4a9b8bedfe47','100825c5-20aa-44aa-a5fc-61ae3d48a1b0','6b5828a3-2397-4691-a44f-c0874b3960a2','4d474255-2093-4027-9599-009d6892d50c','2f406bc9-0b60-4c43-8af3-4853967d6729',1);$q$);
RESET ROLE;
SELECT 'SKYLEE_V6_DATABASE_CHECKS_PASSED:' || count(*) FROM horizon_checks;
ROLLBACK;
