-- Synthetic test pack.
--
-- A deliberately non-clinical Domain Pack used only to exercise the Core. Its
-- attribute names, rules and procedures are placeholders: they encode no
-- clinical criteria and must never be read as such. Real red-flag rules and
-- procedures are authored by the deploying organisation's clinical governance.
--
-- Loaded through the governance role, so loading it also exercises the
-- governance path: approval by an authenticated principal holding
-- GOVERNANCE_APPROVE, and ledgering of every change.

\set QUIET on
SET client_min_messages = warning;
SET ROLE openguard_governance;

INSERT INTO og_core.principal (principal_id, kind, role_code, registration_ref, registration_valid_until) VALUES
  ('gov_lead',     'HUMAN',   'GOVERNANCE_LEAD', 'GOV-0001', '2099-12-31'),
  ('clin_1',       'HUMAN',   'CLINICIAN',       'REG-1001', '2099-12-31'),
  ('clin_2',       'HUMAN',   'CLINICIAN',       'REG-1002', '2099-12-31'),
  ('clin_expired', 'HUMAN',   'CLINICIAN',       'REG-1999', '2000-01-01'),
  ('svc_batch',    'SERVICE', 'CLINICIAN',       NULL,       NULL),
  ('nurse_1',      'HUMAN',   'NURSE',           'REG-2001', '2099-12-31'),
  ('nurse_2',      'HUMAN',   'NURSE',           'REG-2002', '2099-12-31'),
  ('nurse_3',      'HUMAN',   'NURSE',           'REG-2003', '2099-12-31'),
  ('ig_officer',   'HUMAN',   'IG_OFFICER',      'IG-0001',  '2099-12-31');

-- HITL authority matrix
INSERT INTO og_core.authority (role_code, action_class) VALUES
  ('GOVERNANCE_LEAD', 'GOVERNANCE_APPROVE'),
  ('CLINICIAN',       'SEATED_TREATMENT'),
  ('CLINICIAN',       'BED_TREATMENT'),
  ('CLINICIAN',       'POD_TREATMENT'),
  ('NURSE',           'RESOURCE_CONFIRM'),
  ('IG_OFFICER',      'REIDENTIFY');

-- Intake schema. Red-flag attributes are not projected: the guidance plane never sees them.
INSERT INTO og_core.intake_attribute (attribute, value_type, enum_values, min_value, max_value, projected) VALUES
  ('age_band',   'ENUM',    '{AGE_0_17,AGE_18_64,AGE_65_PLUS}', NULL, NULL, true),
  ('category',   'ENUM',    '{CAT_1,CAT_2,CAT_3}',              NULL, NULL, true),
  ('measure_x',  'INTEGER', NULL,                               0,    10,   true),
  ('flag_alpha', 'BOOLEAN', NULL,                               NULL, NULL, false),
  ('flag_beta',  'BOOLEAN', NULL,                               NULL, NULL, false);

INSERT INTO og_core.reason_code (code, description) VALUES
  ('CLINICAL_JUDGEMENT',        'Signer''s judgement differs from the candidate'),
  ('PROCEDURE_NOT_APPROPRIATE', 'Candidate procedure does not fit the presentation'),
  ('NEEDS_FULL_ASSESSMENT',     'Route to standard assessment');

-- Resource classes. POD deliberately has no ratio: it must refuse allocation.
INSERT INTO og_core.resource_class (class_code, staff_qualification, ratio) VALUES
  ('CHAIR', 'QUAL_CHAIR', 4),
  ('BED',   'QUAL_BED',   2),
  ('POD',   'QUAL_POD',   NULL);

-- Closed approved-procedure library. governed_attributes is where a real pack
-- keeps governance-authored dose/route/rate; this synthetic pack keeps none.
DO $$
BEGIN
  PERFORM og_core.authenticate('gov_lead', 'TEST_SMARTCARD');
  INSERT INTO og_core.approved_procedure (procedure_id, version, action_class, required_resource_class, governed_attributes) VALUES
    ('PROC_A',   1, 'SEATED_TREATMENT', 'CHAIR', '{"duration_minutes":45}'),
    ('PROC_B',   1, 'SEATED_TREATMENT', 'CHAIR', '{"duration_minutes":30}'),
    ('PROC_C',   1, 'BED_TREATMENT',    'BED',   '{"duration_minutes":120}'),
    ('PROC_D',   1, 'POD_TREATMENT',    'POD',   '{}'),
    ('PROC_OLD', 1, 'SEATED_TREATMENT', 'CHAIR', '{}');
  UPDATE og_core.approved_procedure SET status = 'RETIRED' WHERE procedure_id = 'PROC_OLD';
END $$;

-- Red-flag rule set: drafted, then activated by an authorised governance lead.
INSERT INTO og_core.rule_set (rule_set_id) VALUES ('RS-TEST-1');
INSERT INTO og_core.rule (rule_set_id, rule_id, attribute, operator, operand, escalation_route) VALUES
  ('RS-TEST-1', 'RF01', 'flag_alpha', 'EQ',  'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-TEST-1', 'RF02', 'flag_beta',  'EQ',  'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-TEST-1', 'RF03', 'measure_x',  'GTE', '8',    'IMMEDIATE_HUMAN_REVIEW');
DO $$
BEGIN
  PERFORM og_core.authenticate('gov_lead', 'TEST_SMARTCARD');
  PERFORM og_core.activate_rule_set('RS-TEST-1');
END $$;

INSERT INTO og_core.resource (resource_id, class_code)
  SELECT format('CHAIR-%s', lpad(g::text, 2, '0')), 'CHAIR' FROM generate_series(1, 24) g;
INSERT INTO og_core.resource (resource_id, class_code) VALUES ('BED-01', 'BED'), ('BED-02', 'BED'), ('POD-01', 'POD');
RESET ROLE;

-- Staffing arrives from the rota feed, which is the control plane service.
SET ROLE openguard_app;
SELECT og_core.set_shift('nurse_1', 'QUAL_CHAIR', true);
SELECT og_core.set_shift('nurse_3', 'QUAL_BED',   true);
RESET ROLE;

RESET client_min_messages;
\set QUIET off
