-- 014 A clearance is only as current as the rule set that gave it (GRD-02, RSK-01).
-- Regression test for Phase 4 adversarial case ADV-UT-020: a session cleared under
-- one rule set must not stay cleared after a stricter rule set is activated.
\ir ../fixtures/synthetic_pack.sql

CREATE FUNCTION pg_temp.sign(p_session uuid, p_inference bigint, p_verdict text DEFAULT 'ACCEPT',
                             p_reason text DEFAULT NULL) RETURNS bigint LANGUAGE plpgsql AS $$
BEGIN
  PERFORM og_core.authenticate('clin_1', 'TEST_SMARTCARD');
  RETURN og_core.record_decision(p_session, p_inference, p_verdict, NULL, NULL, p_reason);
END $$;

-- Before the change: four sessions at different stages, all cleared under RS-TEST-1.
SELECT og_test.arrive(og_test.clear_intake() || '{"measure_x":5}') AS s_mid \gset
SELECT og_test.eq(og_core.run_firewall(:'s_mid'), 'PASS', 'measure_x = 5 passes under RS-TEST-1 (threshold 8)');
SELECT og_test.arrive(og_test.clear_intake() || '{"measure_x":2}') AS s_low \gset
SELECT og_core.run_firewall(:'s_low');
SELECT session_uuid AS s_cand, inference_id AS i_cand FROM og_test.ready_for_signoff() \gset
SELECT session_uuid AS s_signed, inference_id AS i_signed FROM og_test.ready_for_signoff() \gset
SELECT pg_temp.sign(:'s_signed', :'i_signed') AS d_signed \gset
SELECT og_test.ok(og_core.clearance_current(:'s_mid'), 'control: a fresh PASS is a current clearance');

-- Governance tightens the firewall: measure_x >= 5 is now a red flag.
SET ROLE openguard_governance;
INSERT INTO og_core.rule_set (rule_set_id) VALUES ('RS-TEST-STRICT');
INSERT INTO og_core.rule (rule_set_id, rule_id, attribute, operator, operand, escalation_route) VALUES
  ('RS-TEST-STRICT', 'RF01', 'flag_alpha', 'EQ',  'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-TEST-STRICT', 'RF02', 'flag_beta',  'EQ',  'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-TEST-STRICT', 'RF03', 'measure_x',  'GTE', '5',    'IMMEDIATE_HUMAN_REVIEW');
DO $$ BEGIN
  PERFORM og_core.authenticate('gov_lead', 'TEST_SMARTCARD');
  PERFORM og_core.activate_rule_set('RS-TEST-STRICT');
END $$;
RESET ROLE;

-- The guidance plane loses every clearance the active rules did not give.
SELECT og_test.ok(NOT og_core.clearance_current(:'s_mid'), 'a PASS under a retired rule set is no longer a current clearance');
SET ROLE openguard_guidance;
SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_guidance.session_projection WHERE session_uuid = :'s_mid'),
  'the stale session disappears from the guidance projection: the model never receives it');
SELECT og_test.expect_error(format($$SELECT og_guidance.record_inference(%L, 'm', '1', 't', repeat('a', 64),
  'PROC_A', 1, 0.9, 'r', repeat('b', 64), 1, false)$$, :'s_mid'), 'OG015',
  'the guidance role cannot record an inference on a stale clearance');
RESET ROLE;
SELECT og_test.expect_error(format($$SELECT og_test.infer(%L)$$, :'s_mid'), 'OG015',
  '...nor can a superuser: the check is a trigger');

-- A candidate recorded before the change cannot be ACCEPTed or OVERRIDDEN after it.
SELECT og_test.expect_error(format($$SELECT pg_temp.sign(%L, %s)$$, :'s_cand', :'i_cand'), 'OG015',
  'ACCEPT on a candidate whose clearance went stale is refused');
SELECT og_test.expect_error(format($$SELECT pg_temp.sign(%L, %s, 'OVERRIDE', 'CLINICAL_JUDGEMENT')$$, :'s_cand', :'i_cand'), 'OG015',
  'OVERRIDE is refused too: it is also actionable');
SELECT og_test.expect_ok(format($$SELECT pg_temp.sign(%L, %s, 'ESCALATE')$$, :'s_cand', :'i_cand'),
  'ESCALATE stays available: it routes away from automation');

-- A decision signed before the change cannot be actioned after it.
SELECT og_test.expect_error(format($$SELECT og_core.commit_action(%s)$$, :'d_signed'), 'OG015',
  'an ACCEPT signed under the old rules cannot be actioned under the new ones');

-- Remedy: re-evaluate under the active rules.
SELECT og_test.eq(og_core.run_firewall(:'s_mid'), 'STOP', 're-running the firewall stops the session under the new rules');
SELECT og_test.expect_error(format($$SELECT og_test.infer(%L)$$, :'s_mid'), 'OG011', '...and the STOP is terminal');
SELECT og_test.eq(og_core.run_firewall(:'s_low'), 'PASS', 'a session that is still clean re-passes under the new rules');
SELECT og_test.ok(og_core.clearance_current(:'s_low'), '...and its clearance is current again');
SELECT og_test.expect_ok(format($$SELECT og_test.infer(%L)$$, :'s_low'), '...so the guidance plane can propose for it');
SELECT og_test.eq(og_core.run_firewall(:'s_signed'), 'PASS', 'the signed session re-passes');
SELECT og_test.expect_ok(format($$SELECT og_core.commit_action(%s)$$, :'d_signed'), '...and its signed decision can now be actioned');

-- No active rule set: no clearance is current (fail closed for sessions in flight).
SELECT og_test.arrive() AS s_last \gset
SELECT og_core.run_firewall(:'s_last');
SET ROLE openguard_governance;
DO $$ BEGIN
  PERFORM og_core.authenticate('gov_lead', 'TEST_SMARTCARD');
  PERFORM og_core.retire_rule_set('RS-TEST-STRICT');
END $$;
RESET ROLE;
SELECT og_test.expect_error(format($$SELECT og_test.infer(%L)$$, :'s_last'), 'OG015',
  'with no active rule set, no clearance is current');

SELECT og_test.ok(
  (SELECT value::numeric FROM og_kpi.kpi_summary WHERE metric = 'KPI-05 integrity: inference after STOP') = 0,
  'KPI-05 integrity holds');
SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_audit.verify_chain()), 'the ledger verifies clean');
