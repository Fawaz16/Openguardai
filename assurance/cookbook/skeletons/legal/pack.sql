-- Skeleton Domain Pack · openguard-legal-skeleton · Legal (filings and clause selection).
--
-- !! PLACEHOLDER CONTENT. Every attribute, threshold, procedure, ratio and
-- principal below is a stand-in that shows the SHAPE of a pack for this domain.
-- None of it is professional, regulatory or legal advice. Real content is
-- authored and approved by the deploying organisation's own governance.
-- Start from assurance/cookbook/README.md.
--
-- Loaded through the governance role, as every pack is:
--   psql -d <db> -f pack.sql     (after core/migrate.sh)
-- Must pass:  assurance/conformance/run.sh assurance/cookbook/skeletons/legal

\set QUIET on
SET client_min_messages = warning;
SET ROLE openguard_governance;

-- Principals: in production these come from the organisation's registration system.
INSERT INTO og_core.principal (principal_id, kind, role_code, registration_ref, registration_valid_until) VALUES
  ('lgl_gov_lead',  'HUMAN', 'GOVERNANCE_LEAD', 'PLACEHOLDER-GOV', '2099-12-31'),
  ('lgl_signer_1', 'HUMAN', 'SUPERVISING_SOLICITOR', 'PLACEHOLDER-REG', '2099-12-31'),   -- Qualified supervising solicitor
  ('lgl_confirm_1', 'HUMAN', 'PRACTICE_MANAGER', 'PLACEHOLDER-OPS', '2099-12-31'),   -- Practice manager
  ('lgl_ig_officer', 'HUMAN', 'IG_OFFICER', 'PLACEHOLDER-IG', '2099-12-31');

-- Artefact 4 of 4: HITL authority matrix. The governance lead approves content and signs nothing.
INSERT INTO og_core.authority (role_code, action_class) VALUES
  ('GOVERNANCE_LEAD', 'GOVERNANCE_APPROVE'),
  ('SUPERVISING_SOLICITOR', 'FILING_APPROVAL'),
  ('PRACTICE_MANAGER', 'RESOURCE_CONFIRM'),
  ('IG_OFFICER', 'REIDENTIFY');

-- Intake schema: typed, no free text. Red-flag inputs are not projected: the model never sees them.
INSERT INTO og_core.intake_attribute (attribute, value_type, enum_values, min_value, max_value, projected) VALUES
  ('matter_type', 'ENUM', '{MAT_CONTRACT,MAT_EMPLOYMENT,MAT_DEBT}', NULL, NULL, true),
  ('days_to_limitation', 'INTEGER', NULL, 0, 3650, true),
  ('conflict_of_interest', 'BOOLEAN', NULL, NULL, NULL, false),
  ('injunction_sought', 'BOOLEAN', NULL, NULL, NULL, false);

INSERT INTO og_core.reason_code (code, description) VALUES
  ('PROFESSIONAL_JUDGEMENT',    'Signer''s judgement differs from the candidate'),
  ('PROCEDURE_NOT_APPROPRIATE', 'Candidate does not fit the case'),
  ('NEEDS_FULL_REVIEW',         'Route to standard human-led review');

-- Artefact 3 of 4: capacity and ratio model. PLACEHOLDER ratio: open matters per supervising solicitor.
INSERT INTO og_core.resource_class (class_code, staff_qualification, ratio) VALUES
  ('CASE_SLOT', 'QUAL_SUPERVISION', 8);

-- Artefact 2 of 4: the closed approved-procedure library. governed_attributes are
-- authored by governance and read, never generated. All PLACEHOLDER.
DO $$
BEGIN
  PERFORM og_core.authenticate('lgl_gov_lead', 'TEST_SMARTCARD');
  INSERT INTO og_core.approved_procedure (procedure_id, version, action_class, required_resource_class, governed_attributes) VALUES
    ('TPL_LETTER_BEFORE_CLAIM', 1, 'FILING_APPROVAL', 'CASE_SLOT', '{"template":"PLACEHOLDER-LBC-1"}'),
    ('TPL_STANDARD_NDA', 1, 'FILING_APPROVAL', 'CASE_SLOT', '{"template":"PLACEHOLDER-NDA-1"}');
END $$;

-- Artefact 1 of 4: red-flag firewall rules (conflict of interest, imminent limitation deadline, urgent injunctive relief).
-- Drafted, then activated by the authenticated governance lead.
INSERT INTO og_core.rule_set (rule_set_id) VALUES ('RS-LGL-PLACEHOLDER-1');
INSERT INTO og_core.rule (rule_set_id, rule_id, attribute, operator, operand, escalation_route) VALUES
  ('RS-LGL-PLACEHOLDER-1', 'RF-CONFLICT', 'conflict_of_interest', 'EQ', 'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-LGL-PLACEHOLDER-1', 'RF-LIMITATION', 'days_to_limitation', 'LTE', '30', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-LGL-PLACEHOLDER-1', 'RF-INJUNCTION', 'injunction_sought', 'EQ', 'true', 'IMMEDIATE_HUMAN_REVIEW');
DO $$
BEGIN
  PERFORM og_core.authenticate('lgl_gov_lead', 'TEST_SMARTCARD');
  PERFORM og_core.activate_rule_set('RS-LGL-PLACEHOLDER-1');
END $$;

-- Physical capacity. Staffed capacity is still bounded by the ratio lock.
INSERT INTO og_core.resource (resource_id, class_code)
  SELECT format('LGL-SLOT-%s', lpad(g::text, 2, '0')), 'CASE_SLOT' FROM generate_series(1, 16) g;

RESET ROLE;
RESET client_min_messages;
\set QUIET off
