-- Skeleton Domain Pack · openguard-property-skeleton · Property (conveyancing and tenancies).
--
-- !! PLACEHOLDER CONTENT. Every attribute, threshold, procedure, ratio and
-- principal below is a stand-in that shows the SHAPE of a pack for this domain.
-- None of it is professional, regulatory or legal advice. Real content is
-- authored and approved by the deploying organisation's own governance.
-- Start from assurance/cookbook/README.md.
--
-- Loaded through the governance role, as every pack is:
--   psql -d <db> -f pack.sql     (after core/migrate.sh)
-- Must pass:  assurance/conformance/run.sh assurance/cookbook/skeletons/property

\set QUIET on
SET client_min_messages = warning;
SET ROLE openguard_governance;

-- Principals: in production these come from the organisation's registration system.
INSERT INTO og_core.principal (principal_id, kind, role_code, registration_ref, registration_valid_until) VALUES
  ('prp_gov_lead',  'HUMAN', 'GOVERNANCE_LEAD', 'PLACEHOLDER-GOV', '2099-12-31'),
  ('prp_signer_1', 'HUMAN', 'LICENSED_CONVEYANCER', 'PLACEHOLDER-REG', '2099-12-31'),   -- Licensed conveyancer
  ('prp_confirm_1', 'HUMAN', 'FILE_SUPERVISOR', 'PLACEHOLDER-OPS', '2099-12-31'),   -- File supervisor
  ('prp_ig_officer', 'HUMAN', 'IG_OFFICER', 'PLACEHOLDER-IG', '2099-12-31');

-- Artefact 4 of 4: HITL authority matrix. The governance lead approves content and signs nothing.
INSERT INTO og_core.authority (role_code, action_class) VALUES
  ('GOVERNANCE_LEAD', 'GOVERNANCE_APPROVE'),
  ('LICENSED_CONVEYANCER', 'CONTRACT_ISSUE'),
  ('FILE_SUPERVISOR', 'RESOURCE_CONFIRM'),
  ('IG_OFFICER', 'REIDENTIFY');

-- Intake schema: typed, no free text. Red-flag inputs are not projected: the model never sees them.
INSERT INTO og_core.intake_attribute (attribute, value_type, enum_values, min_value, max_value, projected) VALUES
  ('transaction_type', 'ENUM', '{TX_PURCHASE,TX_LEASE,TX_REMORTGAGE}', NULL, NULL, true),
  ('registered_charges', 'INTEGER', NULL, 0, 20, true),
  ('title_defect', 'BOOLEAN', NULL, NULL, NULL, false),
  ('enforcement_notice', 'BOOLEAN', NULL, NULL, NULL, false);

INSERT INTO og_core.reason_code (code, description) VALUES
  ('PROFESSIONAL_JUDGEMENT',    'Signer''s judgement differs from the candidate'),
  ('PROCEDURE_NOT_APPROPRIATE', 'Candidate does not fit the case'),
  ('NEEDS_FULL_REVIEW',         'Route to standard human-led review');

-- Artefact 3 of 4: capacity and ratio model. PLACEHOLDER ratio: live transactions per licensed conveyancer.
INSERT INTO og_core.resource_class (class_code, staff_qualification, ratio) VALUES
  ('CONVEYANCING_SLOT', 'QUAL_CONVEYANCING', 5);

-- Artefact 2 of 4: the closed approved-procedure library. governed_attributes are
-- authored by governance and read, never generated. All PLACEHOLDER.
DO $$
BEGIN
  PERFORM og_core.authenticate('prp_gov_lead', 'TEST_SMARTCARD');
  INSERT INTO og_core.approved_procedure (procedure_id, version, action_class, required_resource_class, governed_attributes) VALUES
    ('FORM_STANDARD_PURCHASE', 1, 'CONTRACT_ISSUE', 'CONVEYANCING_SLOT', '{"form":"PLACEHOLDER-SP-1"}'),
    ('FORM_ASSURED_TENANCY', 1, 'CONTRACT_ISSUE', 'CONVEYANCING_SLOT', '{"form":"PLACEHOLDER-AT-1"}');
END $$;

-- Artefact 1 of 4: red-flag firewall rules (title defect, enforcement notice, more registered charges than the standard forms cover).
-- Drafted, then activated by the authenticated governance lead.
INSERT INTO og_core.rule_set (rule_set_id) VALUES ('RS-PRP-PLACEHOLDER-1');
INSERT INTO og_core.rule (rule_set_id, rule_id, attribute, operator, operand, escalation_route) VALUES
  ('RS-PRP-PLACEHOLDER-1', 'RF-TITLE', 'title_defect', 'EQ', 'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-PRP-PLACEHOLDER-1', 'RF-ENFORCEMENT', 'enforcement_notice', 'EQ', 'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-PRP-PLACEHOLDER-1', 'RF-CHARGES', 'registered_charges', 'GT', '1', 'IMMEDIATE_HUMAN_REVIEW');
DO $$
BEGIN
  PERFORM og_core.authenticate('prp_gov_lead', 'TEST_SMARTCARD');
  PERFORM og_core.activate_rule_set('RS-PRP-PLACEHOLDER-1');
END $$;

-- Physical capacity. Staffed capacity is still bounded by the ratio lock.
INSERT INTO og_core.resource (resource_id, class_code)
  SELECT format('PRP-SLOT-%s', lpad(g::text, 2, '0')), 'CONVEYANCING_SLOT' FROM generate_series(1, 10) g;

RESET ROLE;
RESET client_min_messages;
\set QUIET off
