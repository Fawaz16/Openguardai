-- Domain Pack #1 · openguard-fasttrack-flow · the four artefacts GRD-06 rule 2 requires.
--
-- !! PLACEHOLDER CONTENT. Every attribute name, rule threshold, procedure, duration,
-- ratio and principal below is a stand-in so the Pack can be built and tested.
-- None of it is clinical. Real red-flag rules, the approved SOP library and the
-- nurse-to-chair ratio are authored and approved by the deploying organisation's
-- clinical governance (GRD-02, GRD-01, GRD-05), not by this repository.
--
-- Loaded through the governance role, the same path a real deployment uses:
-- approval by an authenticated GOVERNANCE_LEAD, and every change ledgered.
--
--   psql -d <db> -f packs/openguard-fasttrack-flow/pack.sql     (after core/migrate.sh)

\set QUIET on
SET client_min_messages = warning;
SET ROLE openguard_governance;

-- Principals come from the deploying organisation's registration system in
-- production. These are placeholder identities.
INSERT INTO og_core.principal (principal_id, kind, role_code, registration_ref, registration_valid_until) VALUES
  ('ft_gov_lead',  'HUMAN', 'GOVERNANCE_LEAD', 'PLACEHOLDER-GOV', '2099-12-31'),
  ('ft_clin_1',    'HUMAN', 'CLINICIAN',       'PLACEHOLDER-CLIN', '2099-12-31'),
  ('ft_nurse_1',   'HUMAN', 'NURSE',           'PLACEHOLDER-NRS',  '2099-12-31'),
  ('ft_ig_officer','HUMAN', 'IG_OFFICER',      'PLACEHOLDER-IG',   '2099-12-31');

-- Artefact 4 of 4: HITL authority matrix (who may sign which action class).
INSERT INTO og_core.authority (role_code, action_class) VALUES
  ('GOVERNANCE_LEAD', 'GOVERNANCE_APPROVE'),
  ('CLINICIAN',       'SEATED_TREATMENT'),
  ('NURSE',           'RESOURCE_CONFIRM'),
  ('IG_OFFICER',      'REIDENTIFY');

-- Intake schema. Red-flag inputs are not projected: the guidance plane never sees them.
INSERT INTO og_core.intake_attribute (attribute, value_type, enum_values, min_value, max_value, projected) VALUES
  ('age_band',           'ENUM',    '{AGE_0_17,AGE_18_64,AGE_65_PLUS}', NULL, NULL, true),
  ('presenting_category','ENUM',    '{CAT_A,CAT_B,CAT_C}',              NULL, NULL, true),
  ('severity_index',     'INTEGER', NULL,                               0,    10,   true),
  ('red_flag_a',         'BOOLEAN', NULL,                               NULL, NULL, false),
  ('red_flag_b',         'BOOLEAN', NULL,                               NULL, NULL, false);

INSERT INTO og_core.reason_code (code, description) VALUES
  ('CLINICAL_JUDGEMENT',        'Signer''s judgement differs from the candidate'),
  ('PROCEDURE_NOT_APPROPRIATE', 'Candidate procedure does not fit the presentation'),
  ('NEEDS_FULL_ASSESSMENT',     'Route to standard human-led assessment');

-- Artefact 3 of 3 (capacity model): the seated class. The ratio is a governance
-- parameter; a class with no ratio refuses allocation, so it must be set here.
INSERT INTO og_core.resource_class (class_code, staff_qualification, ratio) VALUES
  ('CHAIR', 'QUAL_CHAIR', 4);   -- PLACEHOLDER ratio: set by site clinical governance

-- Artefact 2 of 4: the closed approved-procedure library.
-- governed_attributes holds the governance-authored values (here, placeholder durations).
DO $$
BEGIN
  PERFORM og_core.authenticate('ft_gov_lead', 'TEST_SMARTCARD');
  INSERT INTO og_core.approved_procedure (procedure_id, version, action_class, required_resource_class, governed_attributes) VALUES
    ('PROC_FT_A',   1, 'SEATED_TREATMENT', 'CHAIR', '{"duration_minutes":45}'),   -- PLACEHOLDER
    ('PROC_FT_B',   1, 'SEATED_TREATMENT', 'CHAIR', '{"duration_minutes":30}'),   -- PLACEHOLDER
    ('PROC_FT_OLD', 1, 'SEATED_TREATMENT', 'CHAIR', '{}');
  UPDATE og_core.approved_procedure SET status = 'RETIRED' WHERE procedure_id = 'PROC_FT_OLD';
END $$;

-- Artefact 1 of 4: the red-flag firewall rules. Drafted, then activated by an
-- authenticated governance lead. Engineering may not change these values (GRD-02).
INSERT INTO og_core.rule_set (rule_set_id) VALUES ('RS-FT-PLACEHOLDER-1');
INSERT INTO og_core.rule (rule_set_id, rule_id, attribute, operator, operand, escalation_route) VALUES
  ('RS-FT-PLACEHOLDER-1', 'RF01', 'red_flag_a',     'EQ',  'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-FT-PLACEHOLDER-1', 'RF02', 'red_flag_b',     'EQ',  'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-FT-PLACEHOLDER-1', 'RF03', 'severity_index', 'GTE', '8',    'IMMEDIATE_HUMAN_REVIEW');  -- PLACEHOLDER threshold
DO $$
BEGIN
  PERFORM og_core.authenticate('ft_gov_lead', 'TEST_SMARTCARD');
  PERFORM og_core.activate_rule_set('RS-FT-PLACEHOLDER-1');
END $$;

-- Physical capacity. Staffed capacity is still bounded by the ratio lock.
INSERT INTO og_core.resource (resource_id, class_code)
  SELECT format('FT-CHAIR-%s', lpad(g::text, 2, '0')), 'CHAIR' FROM generate_series(1, 12) g;

RESET ROLE;

RESET client_min_messages;
\set QUIET off
