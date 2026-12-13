-- 001 · Foundation: preconditions, schemas, default privileges, error catalogue.
--
-- Runs as openguard_owner (migrate.sh issues SET ROLE).

DO $$
BEGIN
  IF pg_catalog.current_setting('server_encoding') <> 'UTF8' THEN
    RAISE EXCEPTION 'Open Guard Core requires a UTF8 database: ledger hashing is defined over UTF-8 bytes.';
  END IF;
  IF pg_catalog.current_setting('server_version_num')::int < 140000 THEN
    RAISE EXCEPTION 'Open Guard Core requires PostgreSQL 14 or later.';
  END IF;
END
$$;

-- Functions are executable by PUBLIC by default in PostgreSQL. Not here:
-- every EXECUTE in the Core is an explicit grant in roles/grants.sql.
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE SCHEMA og_audit;     -- tamper-evident ledger and its verifier (§3)
CREATE SCHEMA og_core;      -- deterministic control plane
CREATE SCHEMA og_ident;     -- direct identifiers; never visible to the guidance plane (GRD-03)
CREATE SCHEMA og_guidance;  -- the only surface the guidance plane can touch
CREATE SCHEMA og_kpi;       -- KPI views computed from the ledger alone (doc 01 §4)

COMMENT ON SCHEMA og_audit    IS 'Append-only, SHA-256 hash-chained audit ledger (Phase 1 doc 02 §3).';
COMMENT ON SCHEMA og_core     IS 'Deterministic control plane. Guardrails are constraints and triggers here.';
COMMENT ON SCHEMA og_ident    IS 'Direct identifiers. No USAGE for the guidance plane (GRD-03).';
COMMENT ON SCHEMA og_guidance IS 'Pseudonymised projection and inference recording. The guidance plane''s whole world.';
COMMENT ON SCHEMA og_kpi      IS 'KPI-01..05 and counter-metrics, derived from ledger events only.';

-- Error catalogue. Custom SQLSTATEs let tests assert that the *right* guard fired.
--
--   OG001  mutation of an append-only record
--   OG002  malformed ledger append
--   OG010  guidance-plane write without a prior passing firewall evaluation (GRD-02)
--   OG011  session is hard-stopped; the automated pathway is terminal (GRD-02)
--   OG012  unknown session
--   OG014  firewall evaluation record inconsistent with its rule set (GRD-02)
--   OG020  procedure is not an active approved procedure (GRD-01)
--   OG030  sign-off not permitted for this principal or candidate (GRD-04)
--   OG031  action without an actionable sign-off (GRD-04)
--   OG040  allocation would breach the staffing ratio lock (GRD-05)
--   OG041  ratio unset: no permissive default (GRD-05)
--   OG042  resource class mismatch or immutable resource attribute (GRD-05)
--   OG043  illegal resource state transition (GRD-05)
--   OG050  intake record violates the declared intake schema (GRD-03, doc 01 §1.3)
--   OG060  governance violation: unauthorised or immutable governance change
--   OG061  rule definition inconsistent with the intake schema
--   OG070  authentication required, or principal does not match authentication

CREATE FUNCTION og_core.forbid_mutation() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION USING
    ERRCODE = 'OG001',
    MESSAGE = format('%s on %I.%I is forbidden: append-only record', TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME),
    HINT    = 'Corrections are new records that reference the original (Phase 1 doc 02 §3.2(c)).';
END
$$;
