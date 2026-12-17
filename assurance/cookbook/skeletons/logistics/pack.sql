-- Skeleton Domain Pack · openguard-logistics-skeleton · Logistics (dispatch and handling).
--
-- !! PLACEHOLDER CONTENT. Every attribute, threshold, procedure, ratio and
-- principal below is a stand-in that shows the SHAPE of a pack for this domain.
-- None of it is professional, regulatory or legal advice. Real content is
-- authored and approved by the deploying organisation's own governance.
-- Start from assurance/cookbook/README.md.
--
-- Loaded through the governance role, as every pack is:
--   psql -d <db> -f pack.sql     (after core/migrate.sh)
-- Must pass:  assurance/conformance/run.sh assurance/cookbook/skeletons/logistics

\set QUIET on
SET client_min_messages = warning;
SET ROLE openguard_governance;

-- Principals: in production these come from the organisation's registration system.
INSERT INTO og_core.principal (principal_id, kind, role_code, registration_ref, registration_valid_until) VALUES
  ('lgx_gov_lead',  'HUMAN', 'GOVERNANCE_LEAD', 'PLACEHOLDER-GOV', '2099-12-31'),
  ('lgx_signer_1', 'HUMAN', 'TRANSPORT_MANAGER', 'PLACEHOLDER-REG', '2099-12-31'),   -- Transport manager (CPC holder)
  ('lgx_confirm_1', 'HUMAN', 'YARD_SUPERVISOR', 'PLACEHOLDER-OPS', '2099-12-31'),   -- Yard supervisor
  ('lgx_ig_officer', 'HUMAN', 'IG_OFFICER', 'PLACEHOLDER-IG', '2099-12-31');

-- Artefact 4 of 4: HITL authority matrix. The governance lead approves content and signs nothing.
INSERT INTO og_core.authority (role_code, action_class) VALUES
  ('GOVERNANCE_LEAD', 'GOVERNANCE_APPROVE'),
  ('TRANSPORT_MANAGER', 'DISPATCH'),
  ('YARD_SUPERVISOR', 'RESOURCE_CONFIRM'),
  ('IG_OFFICER', 'REIDENTIFY');

-- Intake schema: typed, no free text. Red-flag inputs are not projected: the model never sees them.
INSERT INTO og_core.intake_attribute (attribute, value_type, enum_values, min_value, max_value, projected) VALUES
  ('load_category', 'ENUM', '{LOAD_GENERAL,LOAD_CHILLED,LOAD_BULK}', NULL, NULL, true),
  ('route_restriction', 'ENUM', '{ROUTE_NONE,ROUTE_LOW_BRIDGE,ROUTE_WEIGHT_LIMIT}', NULL, NULL, true),
  ('driver_hours_remaining', 'NUMERIC', NULL, 0, 15, true),
  ('dangerous_goods', 'BOOLEAN', NULL, NULL, NULL, false),
  ('vehicle_compliant', 'BOOLEAN', NULL, NULL, NULL, false);

INSERT INTO og_core.reason_code (code, description) VALUES
  ('PROFESSIONAL_JUDGEMENT',    'Signer''s judgement differs from the candidate'),
  ('PROCEDURE_NOT_APPROPRIATE', 'Candidate does not fit the case'),
  ('NEEDS_FULL_REVIEW',         'Route to standard human-led review');

-- Artefact 3 of 4: capacity and ratio model. PLACEHOLDER ratio: loading docks per on-shift dock supervisor.
INSERT INTO og_core.resource_class (class_code, staff_qualification, ratio) VALUES
  ('DOCK_SLOT', 'QUAL_DOCK', 3);

-- Artefact 2 of 4: the closed approved-procedure library. governed_attributes are
-- authored by governance and read, never generated. All PLACEHOLDER.
DO $$
BEGIN
  PERFORM og_core.authenticate('lgx_gov_lead', 'TEST_SMARTCARD');
  INSERT INTO og_core.approved_procedure (procedure_id, version, action_class, required_resource_class, governed_attributes) VALUES
    ('PLAN_STANDARD_ROUTE', 1, 'DISPATCH', 'DOCK_SLOT', '{"plan":"PLACEHOLDER-RT-1"}'),
    ('PLAN_CHILLED_HANDLING', 1, 'DISPATCH', 'DOCK_SLOT', '{"plan":"PLACEHOLDER-CH-1"}');
END $$;

-- Artefact 1 of 4: red-flag firewall rules (dangerous goods, non-compliant vehicle, route restriction, insufficient driver hours).
-- Drafted, then activated by the authenticated governance lead.
INSERT INTO og_core.rule_set (rule_set_id) VALUES ('RS-LGX-PLACEHOLDER-1');
INSERT INTO og_core.rule (rule_set_id, rule_id, attribute, operator, operand, escalation_route) VALUES
  ('RS-LGX-PLACEHOLDER-1', 'RF-DG', 'dangerous_goods', 'EQ', 'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-LGX-PLACEHOLDER-1', 'RF-VEHICLE', 'vehicle_compliant', 'EQ', 'false', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-LGX-PLACEHOLDER-1', 'RF-ROUTE', 'route_restriction', 'NEQ', '"ROUTE_NONE"', 'IMMEDIATE_HUMAN_REVIEW'),
  ('RS-LGX-PLACEHOLDER-1', 'RF-HOURS', 'driver_hours_remaining', 'LT', '2.5', 'IMMEDIATE_HUMAN_REVIEW');
DO $$
BEGIN
  PERFORM og_core.authenticate('lgx_gov_lead', 'TEST_SMARTCARD');
  PERFORM og_core.activate_rule_set('RS-LGX-PLACEHOLDER-1');
END $$;

-- Physical capacity. Staffed capacity is still bounded by the ratio lock.
INSERT INTO og_core.resource (resource_id, class_code)
  SELECT format('LGX-SLOT-%s', lpad(g::text, 2, '0')), 'DOCK_SLOT' FROM generate_series(1, 6) g;

RESET ROLE;
RESET client_min_messages;
\set QUIET off
