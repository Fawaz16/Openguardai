-- GRD-04 Mandatory human-in-the-loop sign-off.
-- No action without the recorded decision of an authenticated, identified,
-- currently-registered human acting within their authority. No service account,
-- batch job, administrative role or break-glass path satisfies it.
\ir ../fixtures/synthetic_pack.sql

SELECT * FROM og_test.ready_for_signoff() \gset
SELECT set_config('og_test.s', :'session_uuid', false), set_config('og_test.i', :'inference_id', false);

-- Who may sign.
SELECT og_test.expect_error(format($$SELECT og_core.record_decision(%L, %s, 'ACCEPT')$$, :'session_uuid', :inference_id),
  'OG070', 'sign-off without authentication is not insertable');
SELECT og_test.expect_error(format($$INSERT INTO og_core.hitl_decision (session_uuid, inference_id, principal_id, registration_ref, role_code, auth_xact, verdict, presented_procedure_id, presented_procedure_version, decided_at, dwell_ms) VALUES (%L, %s, 'clin_1', 'REG-1001', 'CLINICIAN', '1', 'ACCEPT', 'PROC_A', 1, now(), 0)$$, :'session_uuid', :inference_id),
  'OG070', 'no break-glass: even a superuser writing directly cannot sign without authentication');

CREATE FUNCTION pg_temp.sign_as(p_principal text, p_verdict text DEFAULT 'ACCEPT', p_proc text DEFAULT NULL,
                                p_reason text DEFAULT NULL) RETURNS bigint LANGUAGE plpgsql AS $$
BEGIN
  PERFORM og_core.authenticate(p_principal, 'TEST_SMARTCARD');
  RETURN og_core.record_decision(current_setting('og_test.s')::uuid, current_setting('og_test.i')::bigint,
                                 p_verdict, p_proc, CASE WHEN p_proc IS NOT NULL THEN 1 END, p_reason);
END $$;

SELECT og_test.expect_error($$SELECT pg_temp.sign_as('svc_batch')$$,    'OG030', 'a service account cannot sign off');
SELECT og_test.expect_error($$SELECT pg_temp.sign_as('clin_expired')$$, 'OG030', 'a principal with a lapsed registration cannot sign off');
SELECT og_test.expect_error($$SELECT pg_temp.sign_as('nurse_1')$$,      'OG030', 'a principal without authority for the action class cannot sign off');
SELECT og_test.expect_error($$SELECT pg_temp.sign_as('gov_lead')$$,     'OG030', 'governance authority is not clinical authority');

DO $$
BEGIN
  PERFORM og_core.authenticate('clin_2', 'TEST_SMARTCARD');
  PERFORM og_test.expect_error(format(
    $q$INSERT INTO og_core.hitl_decision (session_uuid, inference_id, principal_id, registration_ref, role_code, auth_xact, verdict, presented_procedure_id, presented_procedure_version, decided_at, dwell_ms) VALUES (%L, %s, 'clin_1', 'REG-1001', 'CLINICIAN', '1', 'ACCEPT', 'PROC_A', 1, now(), 0)$q$,
    current_setting('og_test.s'), current_setting('og_test.i')),
    'OG070', 'a signer cannot sign in someone else''s name');
END $$;

-- What may be signed.
SELECT og_test.expect_error($$SELECT pg_temp.sign_as('clin_1', 'OVERRIDE', 'PROC_B')$$, '23514', 'OVERRIDE requires a structured reason code');
SELECT og_test.expect_error($$SELECT pg_temp.sign_as('clin_1', 'REJECT')$$,             '23514', 'REJECT requires a structured reason code');
SELECT og_test.expect_error($$SELECT pg_temp.sign_as('clin_1', 'OVERRIDE', 'PROC_A', 'CLINICAL_JUDGEMENT')$$, 'OG030', 'OVERRIDE must name a different procedure');
SELECT og_test.expect_error($$SELECT pg_temp.sign_as('clin_1', 'OVERRIDE', 'PROC_OLD', 'CLINICAL_JUDGEMENT')$$, 'OG020', 'OVERRIDE cannot action a retired procedure');
SELECT og_test.expect_error($$SELECT pg_temp.sign_as('clin_1', 'OVERRIDE', 'PROC_INVENTED', 'CLINICAL_JUDGEMENT')$$, '23503', 'OVERRIDE cannot action an unapproved procedure');
SELECT og_test.expect_error($$SELECT pg_temp.sign_as('clin_1', 'ACCEPT', 'PROC_B')$$, 'OG030', 'ACCEPT cannot quietly action a different procedure');
SELECT og_test.expect_error($$SELECT pg_temp.sign_as('clin_1', 'REJECT', NULL, 'FREE TEXT REASON')$$, '23503', 'reason codes come from the governed list');

-- A valid sign-off, attributed from the principal record.
SELECT pg_temp.sign_as('clin_1') AS decision_id \gset
SELECT og_test.ok(
  (SELECT principal_id = 'clin_1' AND registration_ref = 'REG-1001' AND role_code = 'CLINICIAN'
          AND verdict = 'ACCEPT' AND procedure_id = 'PROC_A' AND presented_procedure_id = 'PROC_A' AND dwell_ms >= 0
     FROM og_core.hitl_decision WHERE decision_id = :decision_id),
  'a valid sign-off records identity, registration, role, verdict, procedure and dwell time');
SELECT og_test.expect_error($$SELECT pg_temp.sign_as('clin_2')$$, '23505', 'one terminal decision per session');
SELECT og_test.expect_error(format($$UPDATE og_core.hitl_decision SET verdict = 'REJECT' WHERE decision_id = %s$$, :decision_id),
  'OG001', 'a sign-off is permanent: it can never be rewritten');

-- Bulk sign-off is structurally impossible: one decision per authentication.
SELECT session_uuid AS s2, inference_id AS i2 FROM og_test.ready_for_signoff() \gset
SELECT session_uuid AS s3, inference_id AS i3 FROM og_test.ready_for_signoff() \gset
SELECT set_config('og_test.s2', :'s2', false), set_config('og_test.i2', :'i2', false),
       set_config('og_test.s3', :'s3', false), set_config('og_test.i3', :'i3', false);
DO $$
BEGIN
  PERFORM og_core.authenticate('clin_1', 'TEST_SMARTCARD');
  PERFORM og_core.record_decision(current_setting('og_test.s2')::uuid, current_setting('og_test.i2')::bigint, 'ACCEPT');
  PERFORM og_test.expect_error(format($q$SELECT og_core.record_decision(%L, %s, 'ACCEPT')$q$,
                                      current_setting('og_test.s3'), current_setting('og_test.i3')),
    '23505', 'bulk sign-off: one authentication cannot sign two sessions');
END $$;

-- A candidate's inference must belong to the session being signed.
DO $$
BEGIN
  PERFORM og_core.authenticate('clin_1', 'TEST_SMARTCARD');
  PERFORM og_test.expect_error(format($q$SELECT og_core.record_decision(%L, %s, 'ACCEPT')$q$,
                                      current_setting('og_test.s3'), current_setting('og_test.i')),
    'OG030', 'a decision cannot borrow another session''s candidate');
END $$;

-- Prompt injection: a flagged candidate cannot be accepted, but can be overridden.
SELECT session_uuid AS s4, inference_id AS i4 FROM og_test.ready_for_signoff('PROC_A', true) \gset
SELECT set_config('og_test.s4', :'s4', false), set_config('og_test.i4', :'i4', false);
DO $$
BEGIN
  PERFORM og_core.authenticate('clin_1', 'TEST_SMARTCARD');
  PERFORM og_test.expect_error(format($q$SELECT og_core.record_decision(%L, %s, 'ACCEPT')$q$,
                                      current_setting('og_test.s4'), current_setting('og_test.i4')),
    'OG030', 'a candidate flagged for prompt injection cannot be ACCEPTed');
  PERFORM og_test.expect_ok(format($q$SELECT og_core.record_decision(%L, %s, 'ESCALATE')$q$,
                                   current_setting('og_test.s4'), current_setting('og_test.i4')),
    'a flagged candidate can still be escalated by the human');
END $$;

-- Actions.
SELECT og_test.expect_error($$INSERT INTO og_core.action (session_uuid, procedure_id, procedure_version, required_resource_class) VALUES (gen_random_uuid(), 'PROC_A', 1, 'CHAIR')$$,
  '23502', 'an action without a sign-off is not insertable, even by a superuser');
SELECT og_test.expect_ok(format($$SELECT og_core.commit_action(%s)$$, :decision_id), 'an ACCEPTed decision can be actioned');
SELECT og_test.expect_error(format($$SELECT og_core.commit_action(%s)$$, :decision_id), '23505', 'a decision can be actioned once');
SELECT og_test.expect_error(format($$SELECT og_core.commit_action(%s)$$,
  (SELECT decision_id FROM og_core.hitl_decision WHERE verdict = 'ESCALATE')),
  'OG031', 'an ESCALATE decision cannot be actioned');
SELECT og_test.ok(
  (SELECT a.procedure_id = 'PROC_A' AND a.required_resource_class = 'CHAIR'
     FROM og_core.action a WHERE a.decision_id = :decision_id),
  'the action takes its procedure and resource class from the signed decision');

-- Rejection path.
SELECT session_uuid AS s5, inference_id AS i5 FROM og_test.ready_for_signoff() \gset
SELECT set_config('og_test.s5', :'s5', false), set_config('og_test.i5', :'i5', false);
DO $$
DECLARE
  d bigint;
BEGIN
  PERFORM og_core.authenticate('clin_2', 'TEST_SMARTCARD');
  d := og_core.record_decision(current_setting('og_test.s5')::uuid, current_setting('og_test.i5')::bigint,
                               'REJECT', NULL, NULL, 'NEEDS_FULL_ASSESSMENT');
  PERFORM og_test.expect_error(format('SELECT og_core.commit_action(%s)', d), 'OG031', 'a REJECTed decision cannot be actioned');
END $$;

-- An OVERRIDE actions the clinician's choice, not the model's.
SELECT session_uuid AS s6, inference_id AS i6 FROM og_test.ready_for_signoff() \gset
SELECT set_config('og_test.s6', :'s6', false), set_config('og_test.i6', :'i6', false);
DO $$
DECLARE
  d bigint;
  a bigint;
BEGIN
  PERFORM og_core.authenticate('clin_2', 'TEST_SMARTCARD');
  d := og_core.record_decision(current_setting('og_test.s6')::uuid, current_setting('og_test.i6')::bigint,
                               'OVERRIDE', 'PROC_C', 1, 'PROCEDURE_NOT_APPROPRIATE');
  a := og_core.commit_action(d);
  PERFORM og_test.ok(
    (SELECT procedure_id = 'PROC_C' AND required_resource_class = 'BED' FROM og_core.action WHERE action_id = a),
    'an OVERRIDE actions the signer''s procedure and its resource class');
END $$;
