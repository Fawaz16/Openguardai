-- 011 · Input bounds on pre-authentication paths into the ledger (Sentinel audit, area 4)
--
-- Finding: authenticate() is callable before anyone is authenticated and logs
-- every denial to the append-only ledger. Its four arguments were copied into
-- the AUTH_EVENT payload (and p_principal into actor_id) with no shape or length
-- check. Because the ledger can never be pruned, an unauthenticated caller could
-- write arbitrary volumes of arbitrary text into it permanently, including
-- control characters that forge log lines in naive exports.
--
-- Fix: every argument is shape-checked and bounded. A malformed value is denied
-- and evidenced by its SHA-256, never stored verbatim. Test: tests/sql/11.

-- Bounded shapes, defined once.
CREATE FUNCTION og_core.is_principal_id(p text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp
AS $$ SELECT p IS NOT NULL AND p ~ '^[A-Za-z0-9_.:-]{1,64}$' $$;

CREATE FUNCTION og_core.is_auth_method(p text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp
AS $$ SELECT p IS NOT NULL AND p ~ '^[A-Z][A-Z0-9_]{0,39}$' $$;

-- Context fields: printable ASCII, at most 200 characters, NULL allowed.
CREATE FUNCTION og_core.is_bounded_context(p text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp
AS $$ SELECT p IS NULL OR p ~ '^[ -~]{1,200}$' $$;

ALTER TABLE og_core.auth_assertion
  ADD CONSTRAINT auth_assertion_method_shape CHECK (auth_method ~ '^[A-Z][A-Z0-9_]{0,39}$');

ALTER TABLE og_ident.subject_identity
  ADD CONSTRAINT subject_identity_size CHECK (octet_length(identifiers::text) <= 4096);

CREATE OR REPLACE FUNCTION og_core.authenticate(
  p_principal text, p_method text,
  p_source_context text DEFAULT NULL, p_resource_scope text DEFAULT NULL
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_role   text;
  v_reason text;
  v_ok_principal boolean := og_core.is_principal_id(p_principal);
  v_ok_method    boolean := og_core.is_auth_method(p_method);
  v_ok_context   boolean := og_core.is_bounded_context(p_source_context)
                            AND og_core.is_bounded_context(p_resource_scope);
BEGIN
  IF NOT v_ok_principal THEN
    v_reason := 'MALFORMED_PRINCIPAL';
  ELSIF NOT v_ok_method THEN
    v_reason := CASE WHEN coalesce(p_method, '') = '' THEN 'NO_AUTH_METHOD' ELSE 'MALFORMED_AUTH_METHOD' END;
  ELSIF NOT v_ok_context THEN
    v_reason := 'MALFORMED_CONTEXT';
  ELSE
    SELECT p.role_code INTO v_role FROM og_core.principal p WHERE p.principal_id = p_principal;
    IF NOT FOUND THEN
      v_reason := 'UNKNOWN_PRINCIPAL';
    ELSIF EXISTS (SELECT 1 FROM og_core.auth_assertion a
                   WHERE a.xact_id = pg_current_xact_id_if_assigned()) THEN
      v_reason := 'TRANSACTION_ALREADY_AUTHENTICATED';
    END IF;
  END IF;

  -- A denial is logged and returned, not raised: raising would roll back the
  -- AUTH_EVENT recording the denial. Only well-formed values are stored; a
  -- malformed one is represented by its digest.
  IF v_reason IS NOT NULL THEN
    PERFORM og_audit.append_event('AUTH_EVENT', NULL,
      CASE WHEN v_ok_principal THEN p_principal ELSE 'UNKNOWN' END,
      jsonb_strip_nulls(jsonb_build_object(
        'principal_id',   CASE WHEN v_ok_principal THEN p_principal END,
        'principal_id_sha256', CASE WHEN NOT v_ok_principal AND p_principal IS NOT NULL
                                    THEN og_core.sha256_hex(p_principal) END,
        'auth_method',    CASE WHEN v_ok_method THEN p_method END,
        'auth_method_sha256', CASE WHEN NOT v_ok_method AND coalesce(p_method, '') <> ''
                                   THEN og_core.sha256_hex(p_method) END,
        'source_context', CASE WHEN og_core.is_bounded_context(p_source_context) THEN p_source_context END,
        'resource_scope', CASE WHEN og_core.is_bounded_context(p_resource_scope) THEN p_resource_scope END))
      || jsonb_build_object('role_asserted', v_role, 'outcome', 'DENIED', 'reason', v_reason));
    RETURN false;
  END IF;

  INSERT INTO og_core.auth_assertion (xact_id, principal_id, auth_method)
  VALUES (pg_current_xact_id(), p_principal, p_method);

  PERFORM og_audit.append_event('AUTH_EVENT', NULL, p_principal,
    jsonb_build_object(
      'principal_id', p_principal, 'auth_method', p_method, 'role_asserted', v_role,
      'outcome', 'GRANTED',
      'source_context', p_source_context, 'resource_scope', p_resource_scope));
  RETURN true;
END
$$;
