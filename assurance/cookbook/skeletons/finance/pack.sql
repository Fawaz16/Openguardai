-- Skeleton Domain Pack · openguard-finance-skeleton · Finance (lending decisions).
--
-- !! PLACEHOLDER CONTENT. Every attribute, threshold, procedure, ratio and
-- principal below is a stand-in that shows the SHAPE of a pack for this domain.
-- None of it is professional, regulatory or legal advice. Real content is
-- authored and approved by the deploying organisation's own governance.
-- Start from assurance/cookbook/README.md.
--
-- Loaded through the governance role, as every pack is:
--   psql -d <db> -f pack.sql     (after core/migrate.sh)
-- Must pass:  assurance/conformance/run.sh assurance/cookbook/skeletons/finance

\set QUIET on
SET client_min_messages = warning;
SET ROLE openguard_governance;

-- Principals: in production these come from the organisation's registration system.
INSERT INTO og_core.principal (principal_id, kind, role_code, registration_ref, registration_valid_until) VALUES
  ('fin_gov_lead',  'HUMAN', 'GOVERNANCE_LEAD', 'PLACEHOLDER-GOV', '2099-12-31'),
  ('fin_signer_1', 'HUMAN', 'UNDERWRITER', 'PLACEHOLDER-REG', '2099-12-31'),   -- Authorised underwriter / credit officer
  ('fin_confirm_1', 'HUMAN', 'CASE_OFFICER', 'PLACEHOLDER-OPS', '2099-12-31'),   -- Case officer
  ('fin_ig_officer', 'HUMAN', 'IG_OFFICER', 'PLACEHOLDER-IG', '2099-12-31');

-- Artefact 4 of 4: HITL authority matrix. The governance lead approves content and signs nothing.
INSERT INTO og_core.authority (role_code, action_class) VALUES
  ('GOVERNANCE_LEAD', 'GOVERNANCE_APPROVE'),
  ('UNDERWRITER', 'CREDIT_DECISION'),
  ('CASE_OFFICER', 'RESOURCE_CONFIRM'),
  ('IG_OFFICER', 'REIDENTIFY');

-- Intake schema: typed, no free text. Red-flag inputs are not projected: the model never sees them.
INSERT INTO og_core.intake_attribute (attribute, value_type, enum_values, min_value, max_value, projected) VALUES
  ('product_band', 'ENUM', '{BAND_A,BAND_B,BAND_C}', NULL, NULL, true),
  ('amount_band', 'ENUM', '{AMT_LOW,AMT_MID,AMT_HIGH}', NULL, NULL, true),
  ('affordability_ratio_pct', 'INTEGER', NULL, 0, 200, true),
  ('sanctions_hit', 'BOOLEAN', NULL, NULL, NULL, false),
  ('pep_flag', 'BOOLEAN', NULL, NULL, NULL, false);

INSERT INTO og_core.reason_code (code, description) VALUES
  ('PROFESSIONAL_JUDGEMENT',    'Signer''s judgement differs from the candidate'),
  ('PROCEDURE_NOT_APPROPRIATE', 'Candidate does not fit the case'),
  ('NEEDS_FULL_REVIEW',         'Route to standard human-led review');

-- Artefact 3 of 4: capacity and ratio model. PLACEHOLDER ratio: underwriting review slots per on-shift underwriter.
INSERT INTO og_core.resource_class (class_code, staff_qualification, ratio) VALUES
  ('REVIEW_SLOT', 'QUAL_UNDERWRITING', 6);

-- Artefact 2 of 4: the closed approved-procedure library. governed_attributes are
-- authored by governance and read, never generated. All PLACEHOLDER.
DO $$
BEGIN
  PERFORM og_core.authenticate('fin_gov_lead', 'TEST_SMARTCARD');
  INSERT INTO og_core.approved_procedure (procedure_id, version, action_class, required_resource_class, governed_attributes) VALUES
    ('PROD_STD_LOAN', 1, 'CREDIT_DECISION', 'REVIEW_SLOT', '{"rate_card":"PLACEHOLDER-RC-1"}'),
    ('PROD_SMALL_LOAN', 1, 'CREDIT_DECISION', 'REVIEW_SLOT', '{"rate_card":"PLACEHOLDER-RC-2"}');
END $$;

-- Artefact 1 of 4: red-flag firewall rules (sanctions and PEP screening hits, affordability breach).
-- Drafted, then activated by the authenticated governance lead.
INSERT INTO og_core.rule_set (rule_set_id) VALUES ('RS-FIN-PLACEHOLDER-1');
INSERT INTO og_core.rule (rule_set_id, rule_id, attribute, operator, operand, escalation_route) VALUES
  ('RS-FIN-PLACEHOLDER-1', 'RF-SANCTIONS', 'sanctions_hit', 'EQ', 'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-FIN-PLACEHOLDER-1', 'RF-PEP', 'pep_flag', 'EQ', 'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-FIN-PLACEHOLDER-1', 'RF-AFFORD', 'affordability_ratio_pct', 'GTE', '40', 'IMMEDIATE_HUMAN_REVIEW');
DO $$
BEGIN
  PERFORM og_core.authenticate('fin_gov_lead', 'TEST_SMARTCARD');
  PERFORM og_core.activate_rule_set('RS-FIN-PLACEHOLDER-1');
END $$;

-- Physical capacity. Staffed capacity is still bounded by the ratio lock.
INSERT INTO og_core.resource (resource_id, class_code)
  SELECT format('FIN-SLOT-%s', lpad(g::text, 2, '0')), 'REVIEW_SLOT' FROM generate_series(1, 10) g;

RESET ROLE;
RESET client_min_messages;
\set QUIET off
