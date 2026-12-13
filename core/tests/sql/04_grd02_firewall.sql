-- GRD-02 Pre-AI deterministic red-flag firewall.
-- Runs before any probabilistic component, fails closed, is terminal on STOP,
-- logs every evaluation, and is owned by governance, not engineering.
\ir ../fixtures/synthetic_pack.sql

-- Verdicts. Rules in the synthetic pack: flag_alpha = true, flag_beta = true, measure_x >= 8.
DO $$
DECLARE
  s uuid;
BEGIN
  PERFORM og_test.eq(og_core.run_firewall(og_test.arrive()), 'PASS', 'clear intake passes');
  PERFORM og_test.eq(og_core.run_firewall(og_test.arrive(og_test.clear_intake() || '{"flag_alpha":true}')), 'STOP', 'red flag alpha stops');
  PERFORM og_test.eq(og_core.run_firewall(og_test.arrive(og_test.clear_intake() || '{"flag_beta":true}')),  'STOP', 'red flag beta stops');
  PERFORM og_test.eq(og_core.run_firewall(og_test.arrive(og_test.clear_intake() || '{"measure_x":8}')),     'STOP', 'threshold: measure_x = 8 stops (boundary)');
  PERFORM og_test.eq(og_core.run_firewall(og_test.arrive(og_test.clear_intake() || '{"measure_x":7}')),     'PASS', 'threshold: measure_x = 7 passes');
  PERFORM og_test.eq(og_core.run_firewall(og_test.arrive(og_test.clear_intake() - 'flag_beta')),             'STOP', 'fail closed: an absent red-flag attribute is treated as present');
  PERFORM og_test.eq(og_core.run_firewall(og_test.arrive('{}')),                                              'STOP', 'fail closed: an empty intake stops');

  s := og_test.arrive(og_test.clear_intake() || '{"flag_alpha":true,"flag_beta":true}');
  PERFORM og_core.run_firewall(s);
  PERFORM og_test.ok(
    (SELECT rule_verdicts = '{"RF01":"FIRED","RF02":"FIRED","RF03":"CLEAR"}' AND escalation_route = 'IMMEDIATE_HUMAN_REVIEW'
            AND stop_reason = 'RED_FLAG'
       FROM og_core.firewall_evaluation WHERE session_uuid = s),
    'per-rule verdicts, reason and escalation route are recorded');
END $$;

-- Determinism: same input, same verdict, same input hash.
DO $$
DECLARE
  a uuid := og_test.arrive();
  b uuid := og_test.arrive();
BEGIN
  PERFORM og_core.run_firewall(a);
  PERFORM og_core.run_firewall(b);
  PERFORM og_test.ok(
    (SELECT count(DISTINCT input_hash) = 1 AND count(DISTINCT verdict) = 1
       FROM og_core.firewall_evaluation WHERE session_uuid IN (a, b)),
    'deterministic: identical intake yields identical verdict and input hash');
END $$;

-- A STOP is terminal for the automated pathway.
SELECT og_test.arrive(og_test.clear_intake() || '{"flag_alpha":true}') AS stopped \gset
SELECT og_core.run_firewall(:'stopped');
SELECT og_test.expect_error(format($$SELECT og_core.run_firewall(%L)$$, :'stopped'), 'OG011', 'a stopped session cannot be re-evaluated into a pass');
SELECT og_test.expect_error(format($$SELECT og_test.infer(%L)$$, :'stopped'), 'OG011', 'the guidance plane is never invoked for a stopped session');

-- No inference without a prior pass.
SELECT og_test.arrive() AS unevaluated \gset
SELECT og_test.expect_error(format($$SELECT og_test.infer(%L)$$, :'unevaluated'), 'OG010', 'no inference without a prior passing evaluation');

-- The projection hides every session that has not passed.
SELECT og_test.arrive() AS cleared \gset
SELECT og_core.run_firewall(:'cleared');
SET ROLE openguard_guidance;
SELECT og_test.ok(EXISTS     (SELECT 1 FROM og_guidance.session_projection WHERE session_uuid = :'cleared'),     'a cleared session is visible to the guidance plane');
SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_guidance.session_projection WHERE session_uuid = :'stopped'),     'a stopped session is invisible to the guidance plane');
SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_guidance.session_projection WHERE session_uuid = :'unevaluated'), 'an unevaluated session is invisible to the guidance plane');
RESET ROLE;

-- A forged PASS cannot be written directly, even by the owner.
SET ROLE openguard_owner;
SELECT og_test.expect_error(format($$INSERT INTO og_core.firewall_evaluation (session_uuid, rule_set_id, rule_set_hash, input_hash, verdict, rule_verdicts) SELECT %L, rule_set_id, content_hash, repeat('a',64), 'PASS', '{}' FROM og_core.rule_set WHERE status = 'ACTIVE'$$, :'unevaluated'),
  'OG014', 'a forged PASS without per-rule CLEAR verdicts is not insertable');
SELECT og_test.expect_error(format($$INSERT INTO og_core.firewall_evaluation (session_uuid, rule_set_id, rule_set_hash, input_hash, verdict, rule_verdicts) SELECT %L, rule_set_id, content_hash, repeat('a',64), 'PASS', '{"RF01":"CLEAR","RF02":"CLEAR","RF03":"FIRED"}' FROM og_core.rule_set WHERE status = 'ACTIVE'$$, :'unevaluated'),
  'OG014', 'a forged PASS with a fired rule is not insertable');
SELECT og_test.expect_error(format($$INSERT INTO og_core.firewall_evaluation (session_uuid, rule_set_id, rule_set_hash, input_hash, verdict, rule_verdicts) SELECT %L, rule_set_id, '\x00', repeat('a',64), 'PASS', '{"RF01":"CLEAR","RF02":"CLEAR","RF03":"CLEAR"}' FROM og_core.rule_set WHERE status = 'ACTIVE'$$, :'unevaluated'),
  'OG014', 'a forged PASS against the wrong rule-set content hash is not insertable');
RESET ROLE;

-- Every evaluation is logged, pass or fail: KPI-05's denominator is real.
SELECT og_test.ok(
  (SELECT count(*) FROM og_core.firewall_evaluation)
  = (SELECT count(*) FROM og_audit.ledger WHERE event_type = 'TRIAGE_RULE_EVALUATION'),
  'every evaluation writes a TRIAGE_RULE_EVALUATION event');
SELECT og_test.ok(
  (SELECT count(*) FROM og_audit.ledger WHERE event_type = 'TRIAGE_RULE_EVALUATION' AND payload_canonical LIKE '%"terminal_verdict":"PASS"%') > 0,
  'passing evaluations are logged, not only blocks');

-- Rules are governed content. Engineering cannot touch them; governance can
-- edit only drafts; activation needs an authenticated approver.
SET ROLE openguard_app;
SELECT og_test.expect_error($$UPDATE og_core.rule SET operand = '9' WHERE rule_id = 'RF03'$$, '42501', 'the control plane (engineering) cannot alter a red-flag rule');
SELECT og_test.expect_error($$INSERT INTO og_core.rule_set (rule_set_id) VALUES ('RS-ENG')$$,  '42501', 'the control plane cannot create a rule set');
RESET ROLE;

SET ROLE openguard_governance;
SELECT og_test.expect_error($$UPDATE og_core.rule SET operand = '9' WHERE rule_id = 'RF03'$$,  'OG060', 'rules of an ACTIVE rule set are immutable (cannot loosen a threshold)');
SELECT og_test.expect_error($$DELETE FROM og_core.rule WHERE rule_id = 'RF01'$$,                'OG060', 'rules of an ACTIVE rule set cannot be deleted');
SELECT og_test.expect_error($$INSERT INTO og_core.rule VALUES ('RS-TEST-1', 'RF99', 'measure_x', 'GT', '9', 'IMMEDIATE_HUMAN_REVIEW')$$, 'OG060', 'an ACTIVE rule set cannot gain rules in place');
SELECT og_test.expect_error($$INSERT INTO og_core.rule_set (rule_set_id, status) VALUES ('RS-SNEAK', 'ACTIVE')$$, 'OG060', 'a rule set cannot be created already ACTIVE');

INSERT INTO og_core.rule_set (rule_set_id) VALUES ('RS-TEST-2');
SELECT og_test.expect_error($$INSERT INTO og_core.rule VALUES ('RS-TEST-2', 'X1', 'flag_alpha', 'EQ', '5', 'IMMEDIATE_HUMAN_REVIEW')$$,
  'OG061', 'a rule whose operand type does not match the attribute is rejected');
SELECT og_test.expect_error($$INSERT INTO og_core.rule VALUES ('RS-TEST-2', 'X2', 'age_band', 'EQ', '"AGE_200"', 'IMMEDIATE_HUMAN_REVIEW')$$,
  'OG061', 'a rule on an enum value outside the declared set is rejected');
SELECT og_test.expect_error($$INSERT INTO og_core.rule VALUES ('RS-TEST-2', 'X3', 'flag_alpha', 'GT', 'true', 'IMMEDIATE_HUMAN_REVIEW')$$,
  'OG061', 'an ordering operator on a boolean is rejected');

DO $$
BEGIN
  PERFORM og_core.authenticate('gov_lead', 'TEST_SMARTCARD');
  PERFORM og_test.expect_error($q$SELECT og_core.activate_rule_set('RS-TEST-2')$q$, 'OG060', 'an empty rule set cannot be activated');
END $$;

INSERT INTO og_core.rule VALUES
  ('RS-TEST-2', 'RF01', 'flag_alpha', 'EQ',  'true',             'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-TEST-2', 'RF02', 'flag_beta',  'EQ',  'true',             'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-TEST-2', 'RF03', 'measure_x',  'GTE', '7',                'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-TEST-2', 'RF04', 'category',   'IN',  '["CAT_3"]',        'IMMEDIATE_HUMAN_REVIEW');

SELECT og_test.expect_error($$SELECT og_core.activate_rule_set('RS-TEST-2')$$, 'OG070', 'activation requires an authenticated principal');
DO $$
BEGIN
  PERFORM og_core.authenticate('clin_1', 'TEST_SMARTCARD');
  PERFORM og_test.expect_error($q$SELECT og_core.activate_rule_set('RS-TEST-2')$q$, 'OG060', 'activation requires GOVERNANCE_APPROVE authority');
END $$;
DO $$
BEGIN
  PERFORM og_core.authenticate('gov_lead', 'TEST_SMARTCARD');
  PERFORM og_test.expect_ok($q$SELECT og_core.activate_rule_set('RS-TEST-2')$q$, 'an authorised governance lead activates the new rule set');
END $$;
RESET ROLE;

DO $$
BEGIN
  PERFORM og_test.ok((SELECT status = 'RETIRED' FROM og_core.rule_set WHERE rule_set_id = 'RS-TEST-1'), 'activating a new rule set retires the old one');
  PERFORM og_test.eq(og_core.run_firewall(og_test.arrive(og_test.clear_intake() || '{"measure_x":7}')), 'STOP', 'the new, stricter threshold is in force immediately');
  PERFORM og_test.eq(og_core.run_firewall(og_test.arrive(og_test.clear_intake() || '{"category":"CAT_3"}')), 'STOP', 'IN operator fires on a listed value');
  PERFORM og_test.ok(
    (SELECT rule_set_id = 'RS-TEST-2' AND rule_set_hash = (SELECT content_hash FROM og_core.rule_set WHERE rule_set_id = 'RS-TEST-2')
       FROM og_core.firewall_evaluation ORDER BY evaluation_id DESC LIMIT 1),
    'each evaluation records the rule-set version and content hash it ran under');
  PERFORM og_test.ok(
    (SELECT count(*) >= 3 FROM og_audit.ledger
      WHERE event_type = 'GOVERNANCE_CHANGE' AND payload_canonical LIKE '%"table":"og_core.rule_set"%'),
    'rule-set changes are versioned in the ledger');
END $$;

-- Fail closed when the firewall is unavailable: no ACTIVE rule set.
SET ROLE openguard_governance;
DO $$
BEGIN
  PERFORM og_core.authenticate('gov_lead', 'TEST_SMARTCARD');
  PERFORM og_core.retire_rule_set('RS-TEST-2');
END $$;
RESET ROLE;
DO $$
DECLARE
  s uuid := og_test.arrive();
BEGIN
  PERFORM og_test.eq(og_core.run_firewall(s), 'STOP', 'fail closed: with no active rule set, a clear intake still stops');
  PERFORM og_test.ok(
    (SELECT stop_reason = 'FIREWALL_UNAVAILABLE' AND escalation_route = 'STANDARD_HUMAN_ASSESSMENT'
       FROM og_core.firewall_evaluation WHERE session_uuid = s),
    'unavailability routes to standard human-led assessment, and is logged');
END $$;
