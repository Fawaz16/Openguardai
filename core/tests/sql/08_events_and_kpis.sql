-- §3.3 Mandatory logged event types, emitted in-transaction, with mandatory
-- payloads; doc 01 §4 KPIs computable from the ledger alone.
\ir ../fixtures/synthetic_pack.sql

-- One complete journey: arrival -> firewall -> inference -> sign-off -> action
-- -> chair -> treatment complete -> cleaning -> ready.
SELECT og_test.signed_action() AS a \gset
SELECT session_uuid AS s FROM og_core.action WHERE action_id = :a \gset
SELECT og_core.allocate_resource(:a, 'CHAIR-01');
SELECT og_core.transition_resource('CHAIR-01', 'TREATMENT_COMPLETE');
SELECT og_core.transition_resource('CHAIR-01', 'AWAITING_CLEAN');
SELECT og_test.confirm_ready('CHAIR-01');
-- And one hard-stopped arrival.
SELECT og_core.run_firewall(og_test.arrive(og_test.clear_intake() || '{"flag_alpha":true}'));

SELECT og_test.ok(
  (SELECT array_agg(event_type::text ORDER BY event_sequence) FROM og_audit.ledger WHERE session_uuid = :'s')
  = ARRAY['ARRIVAL_REGISTERED', 'TRIAGE_RULE_EVALUATION', 'AI_INFERENCE', 'HITL_DECISION',
          'ACTION_COMMITTED',
          'CAPACITY_STATE_CHANGE',    -- READY -> OCCUPIED
          'CAPACITY_STATE_CHANGE',    -- OCCUPIED -> TREATMENT_COMPLETE
          'CAPACITY_STATE_CHANGE'],   -- TREATMENT_COMPLETE -> AWAITING_CLEAN (person leaves)
  'the session''s ledger trail is complete and in causal order');

SELECT og_test.ok(
  (SELECT count(DISTINCT event_type) = 5 FROM og_audit.ledger
    WHERE event_type IN ('AUTH_EVENT', 'TRIAGE_RULE_EVALUATION', 'AI_INFERENCE', 'HITL_DECISION', 'CAPACITY_STATE_CHANGE')),
  'all five mandatory event types are produced (§3.3)');

-- Mandatory payload fields, per §3.3.
CREATE FUNCTION pg_temp.has_keys(p_type text, p_keys text[]) RETURNS boolean LANGUAGE sql AS $$
  SELECT bool_and(payload_canonical::jsonb ?& p_keys) AND count(*) > 0
    FROM og_audit.ledger WHERE event_type::text = p_type
$$;
SELECT og_test.ok(pg_temp.has_keys('AUTH_EVENT',
  ARRAY['principal_id', 'auth_method', 'role_asserted', 'outcome', 'source_context', 'resource_scope']),
  'AUTH_EVENT carries principal, method, role, outcome, context, scope');
SELECT og_test.ok(pg_temp.has_keys('TRIAGE_RULE_EVALUATION',
  ARRAY['rule_set_id', 'rule_set_hash', 'input_hash', 'rule_verdicts', 'terminal_verdict', 'escalation_route']),
  'TRIAGE_RULE_EVALUATION carries rule-set version, input hash, per-rule and terminal verdicts, route');
SELECT og_test.ok(pg_temp.has_keys('AI_INFERENCE',
  ARRAY['model_id', 'model_version', 'prompt_template_version', 'input_hash', 'procedure_id', 'confidence',
        'output_hash', 'latency_ms', 'injection_detected']),
  'AI_INFERENCE carries model, template, input hash, candidate, confidence, output hash, latency, injection result');
SELECT og_test.ok(pg_temp.has_keys('HITL_DECISION',
  ARRAY['principal_id', 'registration_ref', 'role_code', 'verdict', 'presented_procedure_id',
        'presented_procedure_version', 'reason_code', 'dwell_ms']),
  'HITL_DECISION carries signer, registration, role, verdict, presented procedure, reason, dwell time');
SELECT og_test.ok(
  (SELECT bool_and(payload_canonical::jsonb ?& ARRAY['resource_id', 'resource_class', 'prior_state', 'new_state',
                                                     'actor', 'ratio_evaluation', 'on_shift_qualified'])
     FROM og_audit.ledger WHERE event_type = 'CAPACITY_STATE_CHANGE'
      AND payload_canonical::jsonb ->> 'change' = 'RESOURCE_STATE'),
  'CAPACITY_STATE_CHANGE carries resource, class, prior/new state, actor, ratio evaluation, staff count');

-- Every authoritative record has its ledger event, one-to-one.
SELECT og_test.ok(
      (SELECT count(*) FROM og_core.firewall_evaluation) = (SELECT count(*) FROM og_audit.ledger WHERE event_type = 'TRIAGE_RULE_EVALUATION')
  AND (SELECT count(*) FROM og_core.ai_inference)        = (SELECT count(*) FROM og_audit.ledger WHERE event_type = 'AI_INFERENCE')
  AND (SELECT count(*) FROM og_core.hitl_decision)       = (SELECT count(*) FROM og_audit.ledger WHERE event_type = 'HITL_DECISION')
  AND (SELECT count(*) FROM og_core.action)              = (SELECT count(*) FROM og_audit.ledger WHERE event_type = 'ACTION_COMMITTED')
  AND (SELECT count(*) FROM og_core.session)             = (SELECT count(*) FROM og_audit.ledger WHERE event_type = 'ARRIVAL_REGISTERED'),
  'every evaluation, inference, decision, action and arrival has exactly one ledger event');

-- In-transaction: the record and its event commit or roll back together.
SELECT count(*) AS events_before FROM og_audit.ledger \gset
DO $$
BEGIN
  BEGIN
    PERFORM og_test.arrive();
    RAISE EXCEPTION 'simulated failure after arrival';
  EXCEPTION WHEN raise_exception THEN
    NULL;
  END;
END $$;
SELECT og_test.ok((SELECT count(*) FROM og_audit.ledger) = :events_before,
                  'a rolled-back write leaves neither record nor event');

-- The ledger replays GRD-02 ordering, and the chain is intact.
SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_audit.verify_chain()), 'chain and GRD-02 ordering verify clean');

-- KPIs from the ledger alone (doc 01 §4).
SELECT og_test.ok((SELECT minutes >= 0 FROM og_kpi.kpi01_door_to_decision WHERE session_uuid = :'s'), 'KPI-01 Door-to-Decision is computable');
SELECT og_test.ok((SELECT minutes >= 0 FROM og_kpi.kpi02_door_to_resource WHERE session_uuid = :'s'), 'KPI-02 Door-to-Resource is computable');
SELECT og_test.ok((SELECT acceptance_rate = 1 AND override_rate = 0 AND proposal_rate = 1 FROM og_kpi.kpi03_procedure_acceptance),
                  'KPI-03 acceptance and its counter-metrics are computable; stopped sessions are excluded');
SELECT og_test.ok((SELECT count(*) = 1 FROM og_kpi.kpi04_turnaround), 'KPI-04 turnaround is computable');
SELECT og_test.ok(
  (SELECT stops >= 1 AND passes >= 1 AND pass_with_fired_rule = 0 AND inference_after_stop = 0
     FROM og_kpi.kpi05_firewall_integrity),
  'KPI-05 integrity: no PASS with a fired rule, no inference after a STOP');
-- 10 rows: the nine of migration 009 plus the sign-off corrections counter of 013.
SELECT og_test.ok((SELECT count(*) = 10 FROM og_kpi.kpi_summary), 'KPI summary reports all metrics and counter-metrics');

-- KPIs need no identifiers: the analytics role cannot see any and still computes them.
SET ROLE openguard_verifier;
SELECT og_test.ok((SELECT count(*) > 0 FROM og_kpi.kpi_summary WHERE value IS NOT NULL), 'the read-only verifier role computes KPIs');
SELECT og_test.expect_error($$SELECT * FROM og_ident.subject_identity$$, '42501', '...without any access to identifiers');
RESET ROLE;
