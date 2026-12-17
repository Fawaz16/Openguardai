-- 013 Sign-off corrections: a wrong decision is put right by a new, signed,
-- append-only record that references it, never by rewriting it (closes Core limit 5).
\ir ../fixtures/synthetic_pack.sql

CREATE FUNCTION pg_temp.correct_as(p_principal text, p_decision bigint, p_verdict text,
                                   p_proc text DEFAULT NULL, p_reason text DEFAULT 'CLINICAL_JUDGEMENT') RETURNS bigint
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM og_core.authenticate(p_principal, 'TEST_SMARTCARD');
  RETURN og_core.correct_decision(p_decision, p_verdict, p_proc, CASE WHEN p_proc IS NOT NULL THEN 1 END, p_reason);
END $$;
CREATE FUNCTION pg_temp.sign(p_session uuid, p_inference bigint, p_verdict text DEFAULT 'ACCEPT',
                             p_reason text DEFAULT NULL) RETURNS bigint LANGUAGE plpgsql AS $$
BEGIN
  PERFORM og_core.authenticate('clin_1', 'TEST_SMARTCARD');
  RETURN og_core.record_decision(p_session, p_inference, p_verdict, NULL, NULL, p_reason);
END $$;

-- A decision that has not been actioned yet.
SELECT * FROM og_test.ready_for_signoff() \gset
SELECT pg_temp.sign(:'session_uuid', :inference_id) AS d1 \gset

-- Who may correct.
SELECT og_test.expect_error(format($$SELECT og_core.correct_decision(%s, 'REJECT', NULL, NULL, 'CLINICAL_JUDGEMENT')$$, :d1),
  'OG070', 'a correction without authentication is not insertable');
SELECT og_test.expect_error(format($$SELECT pg_temp.correct_as('svc_batch', %s, 'REJECT')$$, :d1),    'OG030', 'a service account cannot correct');
SELECT og_test.expect_error(format($$SELECT pg_temp.correct_as('clin_expired', %s, 'REJECT')$$, :d1), 'OG030', 'a lapsed registration cannot correct');
SELECT og_test.expect_error(format($$SELECT pg_temp.correct_as('nurse_1', %s, 'REJECT')$$, :d1),      'OG030', 'a role without authority cannot correct');
SELECT og_test.expect_error(format($$INSERT INTO og_core.decision_correction (decision_id, session_uuid, principal_id, registration_ref, role_code, auth_xact, verdict, reason_code, after_action, corrected_at) VALUES (%s, %L, 'clin_1', 'REG-1001', 'CLINICIAN', '1', 'REJECT', 'CLINICAL_JUDGEMENT', false, now())$$, :d1, :'session_uuid'),
  'OG070', 'no break-glass: a superuser writing directly cannot correct without authentication');

-- What a correction must be.
SELECT og_test.expect_error(format($$SELECT pg_temp.correct_as('clin_2', %s, 'REJECT', NULL, NULL)$$, :d1), '23502', 'a correction always carries a reason code');
SELECT og_test.expect_error(format($$SELECT pg_temp.correct_as('clin_2', %s, 'ACCEPT')$$, :d1), 'OG032', 'a correction must change the decision in force (no no-ops)');
SELECT og_test.expect_error(format($$SELECT pg_temp.correct_as('clin_2', %s, 'OVERRIDE', 'PROC_A')$$, :d1), 'OG030', 'OVERRIDE must name a different procedure');
SELECT og_test.expect_error(format($$SELECT pg_temp.correct_as('clin_2', %s, 'OVERRIDE', 'PROC_OLD')$$, :d1), 'OG020', 'a correction cannot action a retired procedure');
SELECT og_test.expect_error(format($$SELECT pg_temp.correct_as('clin_2', %s, 'OVERRIDE', 'PROC_INVENTED')$$, :d1), '23503', 'a correction cannot action an unapproved procedure');
SELECT og_test.expect_error(format($$SELECT pg_temp.correct_as('clin_2', %s, 'REJECT', NULL, 'NOT_A_CODE')$$, :d1), '23503', 'reason codes come from the governed list');
SELECT og_test.expect_error($$SELECT pg_temp.correct_as('clin_2', 999999, 'REJECT')$$, 'OG032', 'there must be a decision to correct');

-- A valid correction, then a correction of the correction.
SELECT pg_temp.correct_as('clin_2', :d1, 'REJECT') AS c1 \gset
SELECT og_test.ok(
  (SELECT principal_id = 'clin_2' AND registration_ref = 'REG-1002' AND session_uuid = :'session_uuid'
          AND supersedes_correction_id IS NULL AND NOT after_action
     FROM og_core.decision_correction WHERE correction_id = :c1),
  'a correction is attributed from the principal record and bound to the original session');
SELECT og_test.eq((SELECT verdict FROM og_core.effective_decision(:d1)), 'REJECT', 'the correction is now the decision in force');
SELECT og_test.eq((SELECT verdict FROM og_core.hitl_decision WHERE decision_id = :d1), 'ACCEPT',
  '...and the original sign-off is untouched');
SELECT og_test.expect_error(format($$SELECT og_core.commit_action(%s)$$, :d1), 'OG031',
  'a decision corrected to REJECT can no longer be actioned');

SELECT pg_temp.correct_as('clin_1', :d1, 'OVERRIDE', 'PROC_B') AS c2 \gset
SELECT og_test.eq((SELECT supersedes_correction_id FROM og_core.decision_correction WHERE correction_id = :c2), :c1::bigint,
  'a later correction records which correction it supersedes');
SELECT og_core.commit_action(:d1) AS a1 \gset
SELECT og_test.ok((SELECT procedure_id = 'PROC_B' FROM og_core.action WHERE action_id = :a1),
  'the action follows the decision in force: the corrected procedure is the one actioned');

-- After the action: recorded and flagged, never silently reversed.
SELECT pg_temp.correct_as('clin_2', :d1, 'ESCALATE', NULL, 'NEEDS_FULL_ASSESSMENT') AS c3 \gset
SELECT og_test.ok((SELECT after_action FROM og_core.decision_correction WHERE correction_id = :c3),
  'a correction after the action is recorded and flagged after_action');
SELECT og_test.ok(EXISTS (SELECT 1 FROM og_core.action WHERE action_id = :a1),
  '...and does not erase what already happened: the follow-up is a human act');

-- Permanence.
SELECT og_test.expect_error(format($$UPDATE og_core.decision_correction SET verdict = 'ACCEPT' WHERE correction_id = %s$$, :c1), 'OG001', 'a correction is permanent');
SELECT og_test.expect_error(format($$DELETE FROM og_core.decision_correction WHERE correction_id = %s$$, :c1), 'OG001', 'a correction cannot be deleted');
SELECT og_test.expect_error($$TRUNCATE og_core.decision_correction$$, 'OG001', 'corrections cannot be truncated');

-- Injection-flagged candidate: a correction cannot ACCEPT it either.
SELECT session_uuid AS si, inference_id AS ii FROM og_test.ready_for_signoff('PROC_A', true) \gset
SELECT pg_temp.sign(:'si', :ii, 'REJECT', 'PROCEDURE_NOT_APPROPRIATE') AS di \gset
SELECT og_test.expect_error(format($$SELECT pg_temp.correct_as('clin_2', %s, 'ACCEPT')$$, :di), 'OG030',
  'a correction cannot ACCEPT a candidate flagged for prompt injection');

-- One signature per authentication, in both directions.
SELECT session_uuid AS s2, inference_id AS i2 FROM og_test.ready_for_signoff() \gset
SELECT og_test.expect_error(format($$SELECT pg_temp.sign(%L, %s), og_core.correct_decision(%s, 'ESCALATE', NULL, NULL, 'CLINICAL_JUDGEMENT')$$,
                                   :'s2', :i2, :di),
  'OG030', 'one authentication cannot sign a decision and then a correction');
SELECT og_test.expect_error(format($$SELECT pg_temp.correct_as('clin_1', %s, 'ESCALATE'), og_core.record_decision(%L, %s, 'ACCEPT')$$,
                                   :di, :'s2', :i2),
  'OG030', 'one authentication cannot sign a correction and then a decision');
SELECT og_test.expect_error(format($$SELECT pg_temp.correct_as('clin_1', %s, 'ESCALATE'), og_core.correct_decision(%s, 'OVERRIDE', 'PROC_B', 1, 'CLINICAL_JUDGEMENT')$$,
                                   :di, :di),
  '23505', 'one authentication cannot sign two corrections');

-- Ledger and KPIs.
SELECT og_test.ok(
  (SELECT count(*) FROM og_audit.ledger WHERE event_type = 'HITL_DECISION'
      AND (payload_canonical::jsonb ->> 'correction_of')::bigint = :d1) = 3,
  'every correction is ledgered as a HITL_DECISION that names the decision it corrects');
SELECT og_test.eq((SELECT verdict FROM og_kpi.session_flow WHERE session_uuid = :'session_uuid'), 'ACCEPT',
  'KPI-03 still measures the original sign-off, so corrections cannot launder the acceptance rate');
SELECT og_test.eq((SELECT value FROM og_kpi.kpi_summary WHERE metric = 'KPI-03 counter: sign-off corrections'), 3::numeric,
  'corrections are counted as their own counter-metric, from the ledger');
SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_audit.verify_chain()), 'the ledger verifies clean');
