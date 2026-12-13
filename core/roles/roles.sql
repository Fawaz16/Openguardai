-- Open Guard AI · Universal Guarded Core
-- roles.sql — cluster-level roles.
--
-- Roles are global to a PostgreSQL cluster, not per database, so this file is
-- idempotent and runs before any per-database migration.
--
-- Every role here is NOLOGIN. A deployment creates its own LOGIN roles and
-- grants each one membership in exactly one of these. None is a superuser, can
-- create roles or databases, replicate, or bypass row-level security.
--
--   openguard_owner        Owns every Core object. Migrations run as this role.
--                          Never granted to an application login.
--   openguard_app          The deterministic control plane service.
--   openguard_guidance     The probabilistic guidance plane. Reads a pseudonymised
--                          projection and records inferences. Nothing else.
--   openguard_governance   Domain governance (in Domain Pack #1: clinical
--                          governance). Rule sets, approved procedures, the
--                          authority matrix, capacity ratios.
--   openguard_verifier     Read-only chain verification and KPI analytics.
--   openguard_reidentifier The separately authorised, separately audited
--                          re-identification join (GRD-03).

DO $$
DECLARE
  r text;
BEGIN
  FOREACH r IN ARRAY ARRAY[
    'openguard_owner',
    'openguard_app',
    'openguard_guidance',
    'openguard_governance',
    'openguard_verifier',
    'openguard_reidentifier'
  ] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = r) THEN
      EXECUTE format(
        'CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS', r);
    END IF;
  END LOOP;
END
$$;
