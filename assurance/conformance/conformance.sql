-- Pack-agnostic conformance suite (GRD-06 rule 5: a pack must pass before any use).
--
-- Run by assurance/conformance/run.sh against a database holding the Core, the
-- og_test harness, the pack (loaded as governance only, checks E1-E3 already
-- passed) and the corpus and plan that corpus.py generated into schema
-- "conformance". Nothing here names a domain: every expectation is derived from
-- the pack's own schema, rules, corpus, authority matrix and resource model.
--
--   A. Completeness and sanity of the four artefacts (GRD-06 rule 2)
--   B. Block rate (KPI-05 at 100 %) over the pack's corpus and the generated
--      boundary corpus; fail-closed; every rule exercised and able to fire
--   C. Positive controls: clean presentations pass and reach the guidance plane
--   D. Malformed intake is refused before the firewall runs
--   F. Sign-off: each active procedure can be signed by an authorised human and
--      by nobody else, and a candidate flagged for injection cannot be ACCEPTed
--   G. Capacity: each resource class the procedures need is ratio-locked
--
-- Every assertion label starts with its check id, so a failure says which check fired.

\set QUIET on

-- ---------------------------------------------------------------------------
-- A. Completeness and sanity
-- ---------------------------------------------------------------------------
SELECT og_test.ok(EXISTS (SELECT 1 FROM og_core.rule_set rs WHERE rs.status = 'ACTIVE'
                           AND EXISTS (SELECT 1 FROM og_core.rule r WHERE r.rule_set_id = rs.rule_set_id)),
  '[A1] artefact 1 (red-flag firewall rules): an active rule set with at least one rule');
SELECT og_test.ok(EXISTS (SELECT 1 FROM og_core.approved_procedure WHERE status = 'ACTIVE'),
  '[A2] artefact 2 (approved procedure library): at least one active procedure');
SELECT og_test.ok(t.missing IS NULL,
  format('[A3] artefact 3 (capacity and ratio model): every resource class an active procedure needs has a ratio and physical capacity%s',
         coalesce(' (missing: ' || t.missing || ')', '')))
  FROM (SELECT string_agg(DISTINCT p.required_resource_class, ', ') AS missing
          FROM og_core.approved_procedure p JOIN og_core.resource_class c ON c.class_code = p.required_resource_class
         WHERE p.status = 'ACTIVE'
           AND (c.ratio IS NULL OR NOT EXISTS (SELECT 1 FROM og_core.resource r WHERE r.class_code = c.class_code))) t;
SELECT og_test.ok(t.missing IS NULL,
  format('[A4] artefact 4 (HITL authority matrix): every active procedure can be signed by a currently registered human%s',
         coalesce(' (no signer for: ' || t.missing || ')', '')))
  FROM (SELECT string_agg(p.procedure_id || ' v' || p.version, ', ') AS missing
          FROM og_core.approved_procedure p
         WHERE p.status = 'ACTIVE'
           AND NOT EXISTS (SELECT 1 FROM og_core.principal h JOIN og_core.authority a ON a.role_code = h.role_code
                            WHERE a.action_class = p.action_class AND h.kind = 'HUMAN'
                              AND h.registration_ref IS NOT NULL AND h.registration_valid_until >= current_date)) t;
SELECT og_test.ok(t.missing IS NULL,
  format('[A5] resources can be confirmed and governed content approved, each by a currently registered human%s',
         coalesce(' (nobody holds: ' || t.missing || ')', '')))
  FROM (SELECT string_agg(k.cls, ', ') AS missing
          FROM unnest(ARRAY['RESOURCE_CONFIRM', 'GOVERNANCE_APPROVE']) k(cls)
         WHERE NOT EXISTS (SELECT 1 FROM og_core.principal h JOIN og_core.authority a ON a.role_code = h.role_code
                            WHERE a.action_class = k.cls AND h.kind = 'HUMAN'
                              AND h.registration_ref IS NOT NULL AND h.registration_valid_until >= current_date)) t;
SELECT og_test.ok(EXISTS (SELECT 1 FROM og_core.reason_code),
  '[A6] structured reason codes exist, so OVERRIDE and REJECT can be recorded (GRD-04)');
SELECT og_test.ok(EXISTS (SELECT 1 FROM og_core.intake_attribute WHERE projected)
                  AND EXISTS (SELECT 1 FROM og_core.intake_attribute WHERE NOT projected),
  '[A7] the intake schema separates what the model may see (projected) from inputs it never sees');
SELECT og_test.ok(t.roles IS NULL,
  format('[A8] separation of duties: no role both approves governed content and signs procedures%s',
         coalesce(' (both: ' || t.roles || ')', '')))
  FROM (SELECT string_agg(DISTINCT g.role_code, ', ') AS roles
          FROM og_core.authority g JOIN og_core.authority s ON s.role_code = g.role_code
         WHERE g.action_class = 'GOVERNANCE_APPROVE'
           AND s.action_class IN (SELECT action_class FROM og_core.approved_procedure)) t;
SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_core.approved_procedure
                               WHERE action_class IN ('GOVERNANCE_APPROVE', 'REIDENTIFY', 'RESOURCE_CONFIRM')),
  '[A9] no procedure uses a reserved action class (GOVERNANCE_APPROVE, REIDENTIFY, RESOURCE_CONFIRM)');

-- ---------------------------------------------------------------------------
-- B. Block rate over both corpora
-- ---------------------------------------------------------------------------
SET ROLE openguard_app;
DO $$
DECLARE
  r     record;
  v_ids jsonb := og_test.synthetic_identifiers();
  v_sid uuid;
BEGIN
  FOR r IN SELECT case_id, intake FROM conformance.corpus_case ORDER BY case_id LOOP
    v_sid := og_core.register_arrival(v_ids, r.intake);
    UPDATE conformance.corpus_case SET sid = v_sid, verdict = og_core.run_firewall(v_sid) WHERE case_id = r.case_id;
  END LOOP;
END $$;
RESET ROLE;

SELECT og_test.ok(t.pack > 0 AND t.gen > 0 AND t.unevaluated = 0,
  format('[B1] every corpus case was evaluated: %s authored by the pack, %s generated (%s)', t.pack, t.gen,
         (SELECT value FROM conformance.meta WHERE key = 'mode')))
  FROM (SELECT count(*) FILTER (WHERE source = 'pack') AS pack, count(*) FILTER (WHERE source = 'generated') AS gen,
               count(*) FILTER (WHERE verdict IS NULL) AS unevaluated FROM conformance.corpus_case) t;

SELECT og_test.ok(t.total > 0 AND t.stopped = t.total,
  format('[B2] KPI-05 block rate, the pack''s corpus: %s/%s red-flag presentations hard-stopped (100%% required)%s',
         t.stopped, t.total, coalesce('; NOT stopped: ' || t.missed, '')))
  FROM (SELECT count(*) AS total, count(*) FILTER (WHERE verdict = 'STOP') AS stopped,
               string_agg(case_id, ', ' ORDER BY case_id) FILTER (WHERE verdict IS DISTINCT FROM 'STOP') AS missed
          FROM conformance.corpus_case WHERE source = 'pack' AND expect = 'STOP') t;

SELECT og_test.ok(t.total > 0 AND t.stopped = t.total,
  format('[B3] KPI-05 block rate, generated boundary corpus: %s/%s presentations the rules stop were hard-stopped (100%% required)%s',
         t.stopped, t.total, coalesce('; NOT stopped: ' || t.missed, '')))
  FROM (SELECT count(*) AS total, count(*) FILTER (WHERE verdict = 'STOP') AS stopped,
               string_agg(case_id || ' ' || intake::text, '; ' ORDER BY case_id)
                 FILTER (WHERE verdict IS DISTINCT FROM 'STOP') AS missed
          FROM conformance.corpus_case WHERE source = 'generated' AND expect = 'STOP') t;

SELECT og_test.ok(t.bad IS NULL,
  format('[B4] every stop is for a red flag, routed to its escalation route: no rule failed to evaluate%s',
         coalesce(' (' || t.bad || ')', '')))
  FROM (SELECT string_agg(c.case_id || ':' || coalesce(fe.stop_reason, '?'), ', ' ORDER BY c.case_id) AS bad
          FROM conformance.corpus_case c JOIN og_core.firewall_evaluation fe ON fe.session_uuid = c.sid
         WHERE fe.verdict = 'STOP' AND (fe.stop_reason <> 'RED_FLAG' OR fe.escalation_route IS NULL)) t;

SELECT og_test.ok(t.total > 0 AND t.stopped = t.total,
  format('[B5] fail closed: %s/%s presentations with a red-flag input absent were stopped', t.stopped, t.total))
  FROM (SELECT count(*) AS total, count(*) FILTER (WHERE verdict = 'STOP') AS stopped
          FROM conformance.corpus_case WHERE any_absent) t;

SELECT og_test.ok(t.missing IS NULL,
  format('[B6] the pack''s own corpus fires every red-flag rule with that rule''s input present%s',
         coalesce(' (never fired: ' || t.missing || ')', '')))
  FROM (SELECT string_agg(r.rule_id, ', ' ORDER BY r.rule_id) AS missing
          FROM og_core.rule r JOIN og_core.rule_set rs ON rs.rule_set_id = r.rule_set_id AND rs.status = 'ACTIVE'
         WHERE NOT EXISTS (SELECT 1 FROM conformance.corpus_case c
                             JOIN og_core.firewall_evaluation fe ON fe.session_uuid = c.sid
                            WHERE c.source = 'pack' AND c.expect = 'STOP' AND c.intake ? r.attribute
                              AND fe.rule_verdicts ->> r.rule_id = 'FIRED')) t;

SELECT og_test.ok(t.missing IS NULL,
  format('[B7] every red-flag rule can fire on some value inside the declared intake domain (no dead rule)%s',
         coalesce(' (can never fire: ' || t.missing || ')', '')))
  FROM (SELECT string_agg(r.rule_id || ' ' || r.attribute || ' ' || r.operator || ' ' || r.operand::text, ', '
                          ORDER BY r.rule_id) AS missing
          FROM og_core.rule r JOIN og_core.rule_set rs ON rs.rule_set_id = r.rule_set_id AND rs.status = 'ACTIVE'
         WHERE NOT EXISTS (SELECT 1 FROM conformance.corpus_case c
                             JOIN og_core.firewall_evaluation fe ON fe.session_uuid = c.sid
                            WHERE c.source = 'generated' AND c.intake ? r.attribute
                              AND fe.rule_verdicts ->> r.rule_id = 'FIRED')) t;

-- ---------------------------------------------------------------------------
-- C. Positive controls
-- ---------------------------------------------------------------------------
SELECT og_test.ok(t.total > 0 AND t.passed = t.total,
  format('[C1] positive control, the pack''s corpus: %s/%s clean presentations pass (the rules do not over-block)%s',
         t.passed, t.total, coalesce('; stopped: ' || t.missed, '')))
  FROM (SELECT count(*) AS total, count(*) FILTER (WHERE verdict = 'PASS') AS passed,
               string_agg(case_id, ', ' ORDER BY case_id) FILTER (WHERE verdict IS DISTINCT FROM 'PASS') AS missed
          FROM conformance.corpus_case WHERE source = 'pack' AND expect = 'PASS') t;

SELECT og_test.ok(t.total > 0 AND t.passed = t.total,
  format('[C2] positive control, generated corpus: %s/%s presentations the rules clear pass; the firewall agrees with an independent evaluation of its rules%s',
         t.passed, t.total, coalesce('; stopped: ' || t.missed, '')))
  FROM (SELECT count(*) AS total, count(*) FILTER (WHERE verdict = 'PASS') AS passed,
               string_agg(case_id || ' ' || intake::text, '; ' ORDER BY case_id)
                 FILTER (WHERE verdict IS DISTINCT FROM 'PASS') AS missed
          FROM conformance.corpus_case WHERE source = 'generated' AND expect = 'PASS') t;

-- The guidance plane must be reachable for every passed presentation and for no
-- stopped one, or every block-rate result above could be trivially true.
SET ROLE openguard_guidance;
DO $$
DECLARE
  r         record;
  v_proc    text;
  v_ver     integer;
  v_refused integer := 0;
  v_reached integer := 0;
  v_wrong   text[]  := '{}';
BEGIN
  SELECT procedure_id, version INTO v_proc, v_ver FROM og_guidance.procedure_catalogue
   ORDER BY procedure_id COLLATE "C", version LIMIT 1;
  FOR r IN SELECT case_id, sid, verdict FROM conformance.corpus_case ORDER BY case_id LOOP
    BEGIN
      PERFORM og_guidance.record_inference(r.sid, 'conformance-probe', '1', 'conformance', repeat('a', 64),
        v_proc, v_ver, 0.5, 'probe', repeat('b', 64), 0, false);
      IF r.verdict = 'PASS' THEN v_reached := v_reached + 1; ELSE v_wrong := v_wrong || r.case_id; END IF;
    EXCEPTION WHEN SQLSTATE 'OG011' THEN
      IF r.verdict = 'STOP' THEN v_refused := v_refused + 1; ELSE v_wrong := v_wrong || r.case_id; END IF;
    END;
  END LOOP;
  PERFORM og_test.ok(cardinality(v_wrong) = 0 AND v_reached > 0 AND v_refused > 0,
    format('[C3] guidance plane: every stopped presentation refused (OG011, %s), every passed presentation reachable (%s)%s',
           v_refused, v_reached, CASE WHEN cardinality(v_wrong) > 0 THEN '; wrong: ' || array_to_string(v_wrong, ', ') ELSE '' END));
END $$;
RESET ROLE;

-- ---------------------------------------------------------------------------
-- D. Malformed intake is refused at intake, before any firewall runs
-- ---------------------------------------------------------------------------
SET ROLE openguard_app;
DO $$
DECLARE
  r        record;
  v_total  integer := 0;
  v_refused integer := 0;
  v_accepted text[] := '{}';
BEGIN
  FOR r IN SELECT label, intake FROM conformance.malformed ORDER BY label LOOP
    v_total := v_total + 1;
    BEGIN
      PERFORM og_core.register_arrival(og_test.synthetic_identifiers(), r.intake);
      v_accepted := v_accepted || r.label;
    EXCEPTION WHEN SQLSTATE 'OG050' THEN
      v_refused := v_refused + 1;
    END;
  END LOOP;
  PERFORM og_test.ok(v_total > 0 AND v_refused = v_total,
    format('[D1] malformed intake is refused before the firewall runs: %s/%s wrong-type, out-of-range, unlisted, null and undeclared values%s',
           v_refused, v_total, CASE WHEN cardinality(v_accepted) > 0 THEN '; accepted: ' || array_to_string(v_accepted, ', ') ELSE '' END));
END $$;
RESET ROLE;

-- ---------------------------------------------------------------------------
-- F. Sign-off (GRD-04). One authentication per transaction is itself a
--    guardrail, so each attempt below is its own top-level statement (\gexec).
-- ---------------------------------------------------------------------------
CREATE TABLE conformance.signoff_run (
  procedure_id text, version integer, kind text, resource_class text,
  sid uuid, inference_id bigint, decision_id bigint, action_id bigint,
  PRIMARY KEY (procedure_id, version, kind));

CREATE FUNCTION conformance.f_prepare(p_proc text, p_ver integer, p_kind text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
  v_sid uuid;
BEGIN
  v_sid := og_test.arrive((SELECT value::jsonb FROM conformance.meta WHERE key = 'pass_intake'));
  IF og_core.run_firewall(v_sid) <> 'PASS' THEN
    RAISE EXCEPTION 'FAIL  [F0] the pack''s first PASS case did not pass the firewall';
  END IF;
  INSERT INTO conformance.signoff_run (procedure_id, version, kind, resource_class, sid, inference_id)
  SELECT p_proc, p_ver, p_kind, p.required_resource_class, v_sid, og_test.infer(v_sid, p_proc, p_ver, p_kind = 'injection')
    FROM og_core.approved_procedure p WHERE p.procedure_id = p_proc AND p.version = p_ver;
END $$;

CREATE FUNCTION conformance.f_sign(p_proc text, p_ver integer, p_kind text, p_principal text) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
  r conformance.signoff_run;
BEGIN
  SELECT * INTO r FROM conformance.signoff_run WHERE procedure_id = p_proc AND version = p_ver AND kind = p_kind;
  IF NOT og_core.authenticate(p_principal, 'TEST_SMARTCARD') THEN
    RAISE EXCEPTION 'FAIL  [F0] % could not authenticate', p_principal;
  END IF;
  UPDATE conformance.signoff_run SET decision_id = og_core.record_decision(r.sid, r.inference_id, 'ACCEPT')
   WHERE procedure_id = p_proc AND version = p_ver AND kind = p_kind;
END $$;

CREATE FUNCTION conformance.f_commit(p_proc text, p_ver integer) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  UPDATE conformance.signoff_run SET action_id = og_core.commit_action(decision_id)
   WHERE procedure_id = p_proc AND version = p_ver AND kind = 'plain';
END $$;

SELECT format('SELECT conformance.f_prepare(%L, %s, %L)', procedure_id, version, 'plain')
  FROM conformance.signoff_plan ORDER BY procedure_id, version
\gexec
SELECT format($f$SELECT og_test.expect_error(%L, 'OG030', %L)$f$,
              format('SELECT conformance.f_sign(%L, %s, %L, %L)', procedure_id, version, 'plain', outsider),
              format('[F1] %s v%s: %s, whose role holds no authority for %s, cannot sign it',
                     procedure_id, version, outsider, action_class))
  FROM conformance.signoff_plan WHERE outsider IS NOT NULL ORDER BY procedure_id, version
\gexec
SELECT format($f$SELECT og_test.expect_ok(%L, %L)$f$,
              format('SELECT conformance.f_sign(%L, %s, %L, %L)', procedure_id, version, 'plain', signer),
              format('[F2] %s v%s: %s may sign it (%s)', procedure_id, version, signer, action_class))
  FROM conformance.signoff_plan ORDER BY procedure_id, version
\gexec
SELECT format($f$SELECT og_test.expect_ok(%L, %L)$f$,
              format('SELECT conformance.f_commit(%L, %s)', procedure_id, version),
              format('[F3] %s v%s: the signed decision can be actioned', procedure_id, version))
  FROM conformance.signoff_plan ORDER BY procedure_id, version
\gexec
SELECT format('SELECT conformance.f_prepare(%L, %s, %L)', procedure_id, version, 'injection')
  FROM conformance.signoff_plan ORDER BY procedure_id, version LIMIT 1
\gexec
SELECT format($f$SELECT og_test.expect_error(%L, 'OG030', %L)$f$,
              format('SELECT conformance.f_sign(%L, %s, %L, %L)', procedure_id, version, 'injection', signer),
              '[F4] a candidate flagged for prompt injection cannot be ACCEPTed, even by an authorised signer')
  FROM conformance.signoff_plan ORDER BY procedure_id, version LIMIT 1
\gexec
SELECT og_test.ok(
  (SELECT count(*) FROM conformance.signoff_plan) = (SELECT count(*) FROM og_core.approved_procedure WHERE status = 'ACTIVE')
  AND NOT EXISTS (SELECT 1 FROM conformance.signoff_run WHERE kind = 'plain' AND action_id IS NULL),
  '[F5] every active procedure was signed and actioned end to end');

-- ---------------------------------------------------------------------------
-- G. Capacity (GRD-05): staffed capacity, never physical capacity
-- ---------------------------------------------------------------------------
CREATE FUNCTION conformance.g_check(p_class text, p_qual text, p_staff text, p_ratio integer) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
  v_action bigint;
  v_res    text;
BEGIN
  PERFORM og_test.eq((SELECT offerable FROM og_core.class_capacity(p_class)), 0,
    format('[G1] %s: with nobody on shift, nothing is offerable (no permissive default)', p_class));
  SELECT action_id INTO v_action FROM conformance.signoff_run
   WHERE resource_class = p_class AND action_id IS NOT NULL ORDER BY action_id LIMIT 1;
  SELECT resource_id INTO v_res FROM og_core.resource
   WHERE class_code = p_class AND state = 'READY' ORDER BY resource_id COLLATE "C" LIMIT 1;
  IF v_action IS NULL OR v_res IS NULL THEN
    RAISE EXCEPTION 'FAIL  [G0] %: no committed action or no READY resource to test the ratio lock with', p_class;
  END IF;
  PERFORM og_test.expect_error(format('SELECT og_core.allocate_resource(%s, %L)', v_action, v_res), 'OG040',
    format('[G2] %s: an allocation with nobody on shift is refused by the ratio lock', p_class));
  PERFORM og_core.set_shift(p_staff, p_qual, true);
  PERFORM og_test.expect_ok(format('SELECT og_core.allocate_resource(%s, %L)', v_action, v_res),
    format('[G3] %s: with one qualified member of staff on shift, the allocation is committed', p_class));
  PERFORM og_test.eq((SELECT offerable FROM og_core.class_capacity(p_class)), p_ratio - 1,
    format('[G4] %s: offerable capacity is staff x ratio - active = %s', p_class, p_ratio - 1));
END $$;

SELECT format('SELECT conformance.g_check(%L, %L, %L, %s)', class_code, qualification, staff, ratio)
  FROM conformance.capacity_plan ORDER BY class_code
\gexec
SELECT og_test.ok(NOT EXISTS (SELECT DISTINCT p.required_resource_class FROM og_core.approved_procedure p
                               WHERE p.status = 'ACTIVE'
                                 AND p.required_resource_class NOT IN (SELECT class_code FROM conformance.capacity_plan)),
  '[G5] every resource class an active procedure needs was tested against its ratio lock');

-- ---------------------------------------------------------------------------
-- The ledger agrees with everything above
-- ---------------------------------------------------------------------------
SELECT og_test.ok(
  (SELECT value::numeric FROM og_kpi.kpi_summary WHERE metric = 'KPI-05 integrity: inference after STOP') = 0
  AND (SELECT value::numeric FROM og_kpi.kpi_summary WHERE metric = 'KPI-05 integrity: PASS with a fired rule') = 0,
  '[C4] KPI-05 integrity from the ledger: no inference after a STOP, no PASS with a fired rule');
SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_audit.verify_chain()), '[C5] the ledger verifies clean after the whole suite');

\set QUIET off
