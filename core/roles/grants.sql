-- Open Guard AI · Universal Guarded Core
-- grants.sql — the entire privilege surface, in one file.
--
-- Reapplied by migrate.sh on every run, after all migrations, as openguard_owner.
-- Review rule: every GRANT below is attack surface; every absent GRANT is a guardrail.
-- tests/sql/09_privilege_surface.sql asserts the properties this file must have.

-- ---------------------------------------------------------------------------
-- 0. Start from nothing.
-- ---------------------------------------------------------------------------
REVOKE ALL ON SCHEMA og_audit, og_core, og_ident, og_guidance, og_kpi, og_meta
  FROM PUBLIC, openguard_app, openguard_guidance, openguard_governance, openguard_verifier, openguard_reidentifier;
REVOKE ALL ON ALL TABLES IN SCHEMA og_audit, og_core, og_ident, og_guidance, og_kpi, og_meta
  FROM PUBLIC, openguard_app, openguard_guidance, openguard_governance, openguard_verifier, openguard_reidentifier;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA og_audit, og_core, og_ident, og_guidance, og_kpi
  FROM PUBLIC, openguard_app, openguard_guidance, openguard_governance, openguard_verifier, openguard_reidentifier;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA og_audit, og_core, og_ident, og_guidance, og_kpi
  FROM PUBLIC, openguard_app, openguard_guidance, openguard_governance, openguard_verifier, openguard_reidentifier;

-- §3.2(a), stated explicitly: no role may mutate the ledger. (Also blocked by
-- trigger for every role, including the owner.)
REVOKE UPDATE, DELETE, TRUNCATE ON og_audit.ledger
  FROM PUBLIC, openguard_app, openguard_guidance, openguard_governance, openguard_verifier, openguard_reidentifier;

-- No role writes the ledger directly. Events are appended only by Core
-- triggers and functions, inside the transaction that made the change. This is
-- stricter than §3.2(a), which grants openguard_app INSERT.

-- ---------------------------------------------------------------------------
-- 1. openguard_app — the deterministic control plane.
--    Writes only through functions. Reads operational state for its UI.
--    No access to og_ident. No direct INSERT/UPDATE/DELETE on any table.
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA og_core, og_kpi TO openguard_app;
GRANT EXECUTE ON FUNCTION
  og_core.authenticate(text, text, text, text),
  og_core.register_arrival(jsonb, jsonb),
  og_core.run_firewall(uuid),
  og_core.record_decision(uuid, bigint, text, text, integer, text),
  og_core.commit_action(bigint),
  og_core.allocate_resource(bigint, text),
  og_core.transition_resource(text, text),
  og_core.set_shift(text, text, boolean),
  og_core.class_capacity(text),
  og_core.authenticate_token(text, text, text),          -- 012: signed identity
  og_core.identity_mode(),
  og_core.correct_decision(bigint, text, text, integer, text),  -- 013: corrections
  og_core.effective_decision(bigint)
TO openguard_app;
GRANT SELECT ON
  og_core.session, og_core.intake_value, og_core.intake_attribute,
  og_core.firewall_evaluation, og_core.ai_inference, og_core.hitl_decision,
  og_core.decision_correction,
  og_core.action, og_core.allocation, og_core.resource, og_core.resource_class,
  og_core.staff_shift, og_core.approved_procedure, og_core.reason_code, og_core.principal
TO openguard_app;
GRANT SELECT ON ALL TABLES IN SCHEMA og_kpi TO openguard_app;

-- ---------------------------------------------------------------------------
-- 2. openguard_guidance — the probabilistic guidance plane. Zero authority.
--    No USAGE on og_core, og_ident or og_audit.
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA og_guidance TO openguard_guidance;
GRANT SELECT ON og_guidance.session_projection, og_guidance.procedure_catalogue TO openguard_guidance;
GRANT EXECUTE ON FUNCTION
  og_guidance.record_inference(uuid, text, text, text, text, text, integer, numeric, text, text, integer, boolean)
TO openguard_guidance;

-- ---------------------------------------------------------------------------
-- 3. openguard_governance — governed content. Triggers enforce approval,
--    immutability and DRAFT-only editing; every change is ledgered.
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA og_core, og_kpi TO openguard_governance;
GRANT EXECUTE ON FUNCTION
  og_core.authenticate(text, text, text, text),
  og_core.activate_rule_set(text),
  og_core.retire_rule_set(text),
  og_core.class_capacity(text),
  og_core.authenticate_token(text, text, text),
  og_core.identity_mode(),
  og_core.require_signed_identity(),   -- one-way ratchet ASSERTED -> SIGNED
  og_core.retire_idp_key(text),        -- removing a way in; never adding one
  -- Not granted to any role: og_core.register_idp_key() (owner, at deployment),
  -- and SELECT on og_core.idp_key (key secrets).
  og_core.valid_enum_values(text[])  -- pure; called by a CHECK constraint with the inserter's privileges
TO openguard_governance;
GRANT SELECT, INSERT         ON og_core.intake_attribute, og_core.reason_code, og_core.rule_set, og_core.resource TO openguard_governance;
GRANT SELECT, INSERT, UPDATE ON og_core.principal, og_core.resource_class, og_core.approved_procedure TO openguard_governance;
GRANT SELECT, INSERT, UPDATE, DELETE ON og_core.rule TO openguard_governance;
GRANT SELECT, INSERT, DELETE ON og_core.authority TO openguard_governance;
GRANT SELECT ON og_core.firewall_evaluation, og_core.hitl_decision, og_core.staff_shift TO openguard_governance;
GRANT SELECT ON ALL TABLES IN SCHEMA og_kpi TO openguard_governance;

-- ---------------------------------------------------------------------------
-- 4. openguard_verifier — read-only. Holds no INSERT anywhere, so chain
--    verification cannot itself write (§3.2(a)).
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA og_audit, og_kpi TO openguard_verifier;
GRANT SELECT ON og_audit.ledger, og_audit.ledger_export, og_audit.ledger_head TO openguard_verifier;
GRANT EXECUTE ON FUNCTION
  og_audit.verify_chain(),
  og_audit.compute_entry_hash(bytea, bigint, text, uuid, text, timestamptz, text),
  og_audit.canonical_json(jsonb),
  og_audit.frame(text),
  og_audit.ts_text(timestamptz)
TO openguard_verifier;
GRANT SELECT ON ALL TABLES IN SCHEMA og_kpi TO openguard_verifier;

-- ---------------------------------------------------------------------------
-- 5. openguard_reidentifier — the separately audited re-identification join.
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA og_core, og_ident TO openguard_reidentifier;
GRANT EXECUTE ON FUNCTION
  og_core.authenticate(text, text, text, text),
  og_core.authenticate_token(text, text, text),
  og_ident.reidentify(uuid, text)
TO openguard_reidentifier;
