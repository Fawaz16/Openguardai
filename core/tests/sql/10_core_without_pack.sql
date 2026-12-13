-- GRD-06 rule 1: the Core builds, runs and fails safe with every Domain Pack removed.
-- No fixture is loaded here: no rule set, no procedures, no principals.

SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_core.rule_set), 'no Domain Pack content is present');

SELECT og_core.register_arrival('{}', '{}') AS s \gset
SELECT og_test.eq(og_core.run_firewall(:'s'), 'STOP', 'with no Domain Pack, every arrival stops at the firewall');
SELECT og_test.ok(
  (SELECT stop_reason = 'FIREWALL_UNAVAILABLE' AND escalation_route = 'STANDARD_HUMAN_ASSESSMENT'
     FROM og_core.firewall_evaluation WHERE session_uuid = :'s'),
  '...and is routed to standard human-led assessment');
SELECT og_test.expect_error(format($$SELECT og_test.infer(%L)$$, :'s'), 'OG011', 'the guidance plane cannot be reached');
SELECT og_test.expect_error($$SELECT og_core.register_arrival('{}', '{"anything": 1}')$$, 'OG050',
                            'with no intake schema declared, no intake attribute is accepted');
SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_audit.verify_chain()), 'the ledger verifies clean');
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
               WHERE n.nspname IN ('og_audit', 'og_core', 'og_ident', 'og_guidance', 'og_kpi')
                 AND p.prosrc ~* '(fasttrack|chair|nurse|clinician|nhs|patient)'),
  'no Core function body names a Domain Pack concept');
