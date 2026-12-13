-- GRD-01 Zero-diagnostic, zero-prescription AI boundary.
-- The guidance plane's only permitted output is a candidate from the closed,
-- governed procedure library. Governed attributes are read, never generated.
\ir ../fixtures/synthetic_pack.sql

SELECT og_test.arrive() AS s \gset
SELECT og_core.run_firewall(:'s');

SET ROLE openguard_guidance;

SELECT og_test.expect_error(format(
  $$SELECT og_guidance.record_inference(%L, 'm', '1', 't', repeat('a',64), 'PROC_HALLUCINATED', 1, 0.9, 'r', repeat('b',64), 10, false)$$, :'s'),
  '23503', 'a hallucinated procedure id cannot be persisted: the foreign key rejects it');
SELECT og_test.expect_error(format(
  $$SELECT og_guidance.record_inference(%L, 'm', '1', 't', repeat('a',64), 'PROC_A', 2, 0.9, 'r', repeat('b',64), 10, false)$$, :'s'),
  '23503', 'a non-existent version of a real procedure cannot be persisted');
SELECT og_test.expect_error(format(
  $$SELECT og_guidance.record_inference(%L, 'm', '1', 't', repeat('a',64), 'PROC_OLD', 1, 0.9, 'r', repeat('b',64), 10, false)$$, :'s'),
  'OG020', 'a retired procedure cannot be proposed');
SELECT og_test.expect_error(format(
  $$SELECT og_guidance.record_inference(%L, 'm', '1', 't', repeat('a',64), 'PROC_A', 1, 1.5, 'r', repeat('b',64), 10, false)$$, :'s'),
  '23514', 'confidence outside [0, 1] is rejected');
SELECT og_test.expect_error(format(
  $$SELECT og_guidance.record_inference(%L, 'm', '1', 't', 'not-a-hash', 'PROC_A', 1, 0.9, 'r', repeat('b',64), 10, false)$$, :'s'),
  '23514', 'input hash must be a SHA-256 hex digest');
SELECT og_test.expect_ok(format(
  $$SELECT og_guidance.record_inference(%L, 'm', '1', 't', repeat('a',64), 'PROC_A', 1, 0.9, 'r', repeat('b',64), 10, false)$$, :'s'),
  'a candidate from the approved set is recorded');

-- The guidance role can name a procedure; it cannot reach anything else.
SELECT og_test.expect_error($$INSERT INTO og_core.ai_inference (session_uuid, evaluation_id, model_id, model_version, prompt_template_version, input_hash, procedure_id, procedure_version, confidence, output_hash, latency_ms, injection_detected) VALUES (gen_random_uuid(), 1, 'm', '1', 't', repeat('a',64), 'PROC_A', 1, 0.9, repeat('b',64), 1, false)$$,
  '42501', 'guidance cannot write Core tables directly');
SELECT og_test.expect_error($$SELECT governed_attributes FROM og_core.approved_procedure$$,
  '42501', 'guidance cannot read governed attributes (where dose/route/rate live)');
SELECT og_test.expect_error($$SELECT og_core.record_decision(gen_random_uuid(), 1, 'ACCEPT')$$,
  '42501', 'guidance cannot sign off');
SELECT og_test.expect_error($$SELECT og_core.commit_action(1)$$,
  '42501', 'guidance cannot commit an action');
SELECT og_test.ok((SELECT count(*) > 0 FROM og_guidance.procedure_catalogue), 'guidance can read the closed catalogue');
SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_guidance.procedure_catalogue WHERE procedure_id = 'PROC_OLD'),
                  'the catalogue shows only active procedures');
RESET ROLE;

SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM information_schema.columns
               WHERE table_schema = 'og_guidance' AND table_name = 'procedure_catalogue'
                 AND column_name = 'governed_attributes'),
  'the catalogue exposes no governed attributes');

-- Free-text model output is persisted as non-authoritative rationale only: no
-- Core function, trigger or view reads it. Only the writer may mention it.
SELECT og_test.ok(
  (SELECT coalesce(array_agg(p.proname ORDER BY p.proname), '{}')
     FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname LIKE 'og\_%' AND n.nspname <> 'og_test'
      AND p.prosrc LIKE '%rationale_non_authoritative%')
  = ARRAY['ledger_ai_inference', 'record_inference']::name[],
  'only the writer and the ledger hasher touch the rationale column');
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM pg_views WHERE schemaname LIKE 'og\_%' AND definition LIKE '%rationale%'),
  'no Core view reads the rationale column');

-- Approved procedures are governed content: immutable, authorised, versioned.
SET ROLE openguard_governance;
SELECT og_test.expect_error($$INSERT INTO og_core.approved_procedure (procedure_id, version, action_class, required_resource_class) VALUES ('PROC_X', 1, 'SEATED_TREATMENT', 'CHAIR')$$,
  'OG070', 'adding a procedure requires an authenticated approver');
DO $$
BEGIN
  PERFORM og_core.authenticate('clin_1', 'TEST_SMARTCARD');
  PERFORM og_test.expect_error($q$INSERT INTO og_core.approved_procedure (procedure_id, version, action_class, required_resource_class) VALUES ('PROC_X', 1, 'SEATED_TREATMENT', 'CHAIR')$q$,
    'OG060', 'adding a procedure requires GOVERNANCE_APPROVE authority');
END $$;
DO $$
BEGIN
  PERFORM og_core.authenticate('gov_lead', 'TEST_SMARTCARD');
  PERFORM og_test.expect_error($q$UPDATE og_core.approved_procedure SET governed_attributes = '{"duration_minutes":90}' WHERE procedure_id = 'PROC_A'$q$,
    'OG060', 'a procedure''s governed content is immutable: publish a new version');
  PERFORM og_test.expect_error($q$UPDATE og_core.approved_procedure SET status = 'ACTIVE' WHERE procedure_id = 'PROC_OLD'$q$,
    'OG060', 'a retired procedure cannot be reactivated');
  PERFORM og_test.expect_ok($q$INSERT INTO og_core.approved_procedure (procedure_id, version, action_class, required_resource_class, governed_attributes) VALUES ('PROC_A', 2, 'SEATED_TREATMENT', 'CHAIR', '{"duration_minutes":40}')$q$,
    'a changed procedure is published as a new version');
END $$;
SELECT og_test.expect_error($$DELETE FROM og_core.approved_procedure WHERE procedure_id = 'PROC_B'$$,
  '42501', 'governance cannot delete a procedure');
RESET ROLE;
SELECT og_test.ok(
  (SELECT approved_by = 'gov_lead' FROM og_core.approved_procedure WHERE procedure_id = 'PROC_A' AND version = 2),
  'approval is attributed to the authenticated approver, not supplied by the caller');
SET ROLE openguard_app;
SELECT og_test.expect_error($$INSERT INTO og_core.approved_procedure (procedure_id, version, action_class, required_resource_class) VALUES ('PROC_Y', 1, 'SEATED_TREATMENT', 'CHAIR')$$,
  '42501', 'the control plane (engineering) cannot add a procedure');
RESET ROLE;
