-- 012 · Signed identity: the database verifies who is acting (closes Core limit 1).
--
-- Before this migration, og_core.authenticate() recorded an identity the
-- application *asserted*. A compromised application login could assert any
-- principal. Here the identity provider signs a short-lived token and the
-- database verifies it, so the application relays identity but cannot mint it.
--
-- Token (compact, ASCII):   v1.<key_id>.<claims_b64url>.<signature_b64url>
--   signature = HMAC-SHA256(key, "v1.<key_id>.<claims_b64url>")
--   claims    = JSON object: sub (principal), mth (auth method), aud ("openguard"),
--               iat, exp (Unix seconds), jti (single-use nonce)
--
-- What the database enforces, in og_core.authenticate_token():
--   * the key is registered and ACTIVE; the signature verifies
--   * aud is "openguard"; iat is not in the future (30 s skew);
--     exp is in the future; the token lives at most 300 s
--   * the jti has never been used (single use; replay is refused)
--   * the principal exists; one authentication per transaction (as before)
-- Every outcome is ledgered as AUTH_EVENT. A malformed token is recorded only
-- as its SHA-256 (CONTRIBUTING invariant 7).
--
-- Identity mode is a one-way ratchet, ASSERTED -> SIGNED (GRD-06: enforcement
-- may only go up). In SIGNED mode og_core.authenticate() refuses every call,
-- so asserted identity cannot satisfy any guard: sign-off, READY confirmation,
-- re-identification or governance approval.
--
-- Key custody: secrets are readable only by openguard_owner. No application
-- role can SELECT them, so a compromised application cannot forge a token.
-- Keys are registered by the owner (a deployment act, not an application one)
-- through og_core.register_idp_key(), which no role is granted.
--
-- New error code:  OG071  identity key or identity-mode change not permitted

-- ---------------------------------------------------------------------------
-- Primitives: HMAC-SHA256 (RFC 2104) and base64url, no extensions needed.
-- ---------------------------------------------------------------------------
CREATE FUNCTION og_core.hmac_sha256(p_key bytea, p_msg bytea) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  k    bytea := p_key;
  ipad bytea;
  opad bytea;
  i    integer;
BEGIN
  IF octet_length(k) > 64 THEN
    k := sha256(k);
  END IF;
  k := k || decode(repeat('00', 64 - octet_length(k)), 'hex');
  ipad := k;
  opad := k;
  FOR i IN 0..63 LOOP
    ipad := set_byte(ipad, i, get_byte(k, i) # 54);   -- 0x36
    opad := set_byte(opad, i, get_byte(k, i) # 92);   -- 0x5c
  END LOOP;
  RETURN sha256(opad || sha256(ipad || p_msg));
END
$$;

CREATE FUNCTION og_core.b64url_decode(p text) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT decode(translate(p, '-_', '+/') || repeat('=', (4 - length(p) % 4) % 4), 'base64')
$$;

CREATE FUNCTION og_core.b64url_encode(p bytea) RETURNS text
LANGUAGE sql IMMUTABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT translate(rtrim(replace(encode(p, 'base64'), E'\n', ''), '='), '+/', '-_')
$$;

-- Compares two digests in time independent of where they first differ.
CREATE FUNCTION og_core.digest_equal(a bytea, b bytea) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  acc integer := 0;
  i   integer;
BEGIN
  IF a IS NULL OR b IS NULL OR octet_length(a) <> octet_length(b) THEN
    RETURN false;
  END IF;
  FOR i IN 0..octet_length(a) - 1 LOOP
    acc := acc | (get_byte(a, i) # get_byte(b, i));
  END LOOP;
  RETURN acc = 0;
END
$$;

-- ---------------------------------------------------------------------------
-- Identity-provider keys
-- ---------------------------------------------------------------------------
CREATE TABLE og_core.idp_key (
  key_id        text PRIMARY KEY CHECK (key_id ~ '^[A-Za-z0-9_-]{1,32}$'),
  secret        bytea NOT NULL CHECK (octet_length(secret) BETWEEN 32 AND 256),
  status        text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'RETIRED')),
  registered_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
COMMENT ON TABLE og_core.idp_key IS
  'HMAC keys shared with the identity provider. Readable by openguard_owner only. '
  'The ledger records each key''s SHA-256 fingerprint, never the secret.';

CREATE FUNCTION og_core.guard_idp_key() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.status := 'ACTIVE';
    NEW.registered_at := clock_timestamp();
    RETURN NEW;
  END IF;
  IF (NEW.key_id, NEW.secret, NEW.registered_at) IS DISTINCT FROM (OLD.key_id, OLD.secret, OLD.registered_at)
     OR NOT (OLD.status = 'ACTIVE' AND NEW.status = 'RETIRED') THEN
    RAISE EXCEPTION USING ERRCODE = 'OG071',
      MESSAGE = 'identity keys are immutable; the only permitted change is ACTIVE -> RETIRED';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER idp_key_guard
  BEFORE INSERT OR UPDATE ON og_core.idp_key
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_idp_key();
CREATE TRIGGER idp_key_no_delete
  BEFORE DELETE ON og_core.idp_key
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();
CREATE TRIGGER idp_key_no_truncate
  BEFORE TRUNCATE ON og_core.idp_key
  FOR EACH STATEMENT EXECUTE FUNCTION og_core.forbid_mutation();

CREATE FUNCTION og_core.ledger_idp_key() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM og_audit.append_event('GOVERNANCE_CHANGE', NULL, og_core.actor(),
    jsonb_build_object(
      'table', 'og_core.idp_key',
      'operation', TG_OP,
      'row', jsonb_build_object(
        'key_id', NEW.key_id,
        'status', NEW.status,
        'fingerprint_sha256', encode(sha256(NEW.secret), 'hex'))));
  RETURN NULL;
END
$$;
CREATE TRIGGER idp_key_ledger
  AFTER INSERT OR UPDATE ON og_core.idp_key
  FOR EACH ROW EXECUTE FUNCTION og_core.ledger_idp_key();

-- Run by the owner at deployment. Deliberately granted to no role.
CREATE FUNCTION og_core.register_idp_key(p_key_id text, p_secret bytea) RETURNS void
LANGUAGE sql
SET search_path = pg_catalog, pg_temp
AS $$
  INSERT INTO og_core.idp_key (key_id, secret) VALUES (p_key_id, p_secret)
$$;

-- Retiring a key only removes a way in, so an authenticated governance approver may do it.
CREATE FUNCTION og_core.retire_idp_key(p_key_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM og_core.require_governance_approver();
  UPDATE og_core.idp_key SET status = 'RETIRED' WHERE key_id = p_key_id AND status = 'ACTIVE';
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'OG071', MESSAGE = format('identity key %s is not ACTIVE', p_key_id);
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- Single-use token ledger (replay protection)
-- ---------------------------------------------------------------------------
CREATE TABLE og_core.token_use (
  jti          text PRIMARY KEY CHECK (jti ~ '^[A-Za-z0-9_-]{16,64}$'),
  key_id       text NOT NULL REFERENCES og_core.idp_key,
  principal_id text NOT NULL REFERENCES og_core.principal,
  expires_at   timestamptz NOT NULL,
  used_at      timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER token_use_append_only
  BEFORE UPDATE OR DELETE ON og_core.token_use
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();
CREATE TRIGGER token_use_no_truncate
  BEFORE TRUNCATE ON og_core.token_use
  FOR EACH STATEMENT EXECUTE FUNCTION og_core.forbid_mutation();

ALTER TABLE og_core.auth_assertion ADD COLUMN token_jti text UNIQUE REFERENCES og_core.token_use;
COMMENT ON COLUMN og_core.auth_assertion.token_jti IS
  'Set when the identity was verified from a signed token; NULL when it was asserted.';

-- ---------------------------------------------------------------------------
-- Identity mode: ASSERTED -> SIGNED, never back.
-- ---------------------------------------------------------------------------
CREATE TABLE og_core.identity_policy (
  singleton  boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  mode       text NOT NULL CHECK (mode IN ('ASSERTED', 'SIGNED')),
  changed_by text REFERENCES og_core.principal,
  changed_at timestamptz
);
INSERT INTO og_core.identity_policy (mode) VALUES ('ASSERTED');

CREATE FUNCTION og_core.guard_identity_policy() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    RAISE EXCEPTION USING ERRCODE = 'OG071', MESSAGE = 'there is exactly one identity policy';
  END IF;
  IF NOT (OLD.mode = 'ASSERTED' AND NEW.mode = 'SIGNED') THEN
    RAISE EXCEPTION USING ERRCODE = 'OG071',
      MESSAGE = format('identity mode may only move ASSERTED -> SIGNED (attempted %s -> %s)', OLD.mode, NEW.mode),
      HINT = 'Enforcement may only go up (GRD-06 rule 3).';
  END IF;
  NEW.changed_at := clock_timestamp();
  RETURN NEW;
END
$$;
CREATE TRIGGER identity_policy_guard
  BEFORE INSERT OR UPDATE ON og_core.identity_policy
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_identity_policy();
CREATE TRIGGER identity_policy_no_delete
  BEFORE DELETE ON og_core.identity_policy
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();
CREATE TRIGGER identity_policy_no_truncate
  BEFORE TRUNCATE ON og_core.identity_policy
  FOR EACH STATEMENT EXECUTE FUNCTION og_core.forbid_mutation();
CREATE TRIGGER identity_policy_ledger
  AFTER UPDATE ON og_core.identity_policy
  FOR EACH ROW EXECUTE FUNCTION og_core.ledger_governance_change();

CREATE FUNCTION og_core.identity_mode() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT mode FROM og_core.identity_policy
$$;

CREATE FUNCTION og_core.require_signed_identity() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_approver text := og_core.require_governance_approver();
BEGIN
  IF NOT EXISTS (SELECT 1 FROM og_core.idp_key WHERE status = 'ACTIVE') THEN
    RAISE EXCEPTION USING ERRCODE = 'OG071',
      MESSAGE = 'no ACTIVE identity key is registered; SIGNED mode would lock every person out';
  END IF;
  UPDATE og_core.identity_policy SET mode = 'SIGNED', changed_by = v_approver;
END
$$;

-- ---------------------------------------------------------------------------
-- Asserted authentication: unchanged from 011, except that SIGNED mode refuses it.
-- ---------------------------------------------------------------------------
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
  ELSIF og_core.identity_mode() = 'SIGNED' THEN
    v_reason := 'SIGNED_IDENTITY_REQUIRED';
  ELSE
    SELECT p.role_code INTO v_role FROM og_core.principal p WHERE p.principal_id = p_principal;
    IF NOT FOUND THEN
      v_reason := 'UNKNOWN_PRINCIPAL';
    ELSIF EXISTS (SELECT 1 FROM og_core.auth_assertion a
                   WHERE a.xact_id = pg_current_xact_id_if_assigned()) THEN
      v_reason := 'TRANSACTION_ALREADY_AUTHENTICATED';
    END IF;
  END IF;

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
      'outcome', 'GRANTED', 'identity', 'ASSERTED',
      'source_context', p_source_context, 'resource_scope', p_resource_scope));
  RETURN true;
END
$$;

-- ---------------------------------------------------------------------------
-- Signed authentication
-- ---------------------------------------------------------------------------
CREATE FUNCTION og_core.authenticate_token(
  p_token text, p_source_context text DEFAULT NULL, p_resource_scope text DEFAULT NULL
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  c_max_lifetime constant integer := 300;
  c_skew         constant integer := 30;
  v_parts   text[];
  v_kid     text;
  v_key     og_core.idp_key;
  v_claims  jsonb;
  v_sub     text;
  v_mth     text;
  v_jti     text;
  v_iat     numeric;
  v_exp     numeric;
  v_now     numeric := extract(epoch FROM clock_timestamp());
  v_role    text;
  v_reason  text;
  v_shape   boolean := p_token IS NOT NULL
                       AND octet_length(p_token) <= 1500
                       -- PostgreSQL caps a regex repetition at 255; the claims part is bounded by the length check above.
                       AND p_token ~ '^v1\.[A-Za-z0-9_-]{1,32}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{43}$';
  v_ok_context boolean := og_core.is_bounded_context(p_source_context)
                          AND og_core.is_bounded_context(p_resource_scope);
BEGIN
  IF NOT v_shape THEN
    v_reason := 'MALFORMED_TOKEN';
  ELSIF NOT v_ok_context THEN
    v_reason := 'MALFORMED_CONTEXT';
  ELSE
    v_parts := string_to_array(p_token, '.');
    v_kid   := v_parts[2];
    SELECT * INTO v_key FROM og_core.idp_key WHERE key_id = v_kid;
    IF NOT FOUND OR v_key.status <> 'ACTIVE' THEN
      v_reason := 'UNKNOWN_OR_RETIRED_KEY';
    ELSIF NOT og_core.digest_equal(
                og_core.hmac_sha256(v_key.secret, convert_to(v_parts[1] || '.' || v_parts[2] || '.' || v_parts[3], 'UTF8')),
                og_core.b64url_decode(v_parts[4])) THEN
      v_reason := 'BAD_SIGNATURE';
    END IF;
  END IF;

  -- Claims are read only after the signature verifies: before that they are attacker-controlled.
  IF v_reason IS NULL THEN
    BEGIN
      v_claims := convert_from(og_core.b64url_decode(v_parts[3]), 'UTF8')::jsonb;
      IF jsonb_typeof(v_claims) <> 'object'
         OR jsonb_typeof(v_claims -> 'iat') <> 'number' OR jsonb_typeof(v_claims -> 'exp') <> 'number' THEN
        RAISE EXCEPTION 'claims shape';
      END IF;
      v_sub := v_claims ->> 'sub';
      v_mth := v_claims ->> 'mth';
      v_jti := v_claims ->> 'jti';
      v_iat := (v_claims ->> 'iat')::numeric;
      v_exp := (v_claims ->> 'exp')::numeric;
    EXCEPTION WHEN OTHERS THEN
      v_reason := 'MALFORMED_CLAIMS';
    END;
  END IF;

  IF v_reason IS NULL THEN
    IF NOT og_core.is_principal_id(v_sub) OR NOT og_core.is_auth_method(v_mth)
       OR v_jti IS NULL OR v_jti !~ '^[A-Za-z0-9_-]{16,64}$' THEN
      v_reason := 'MALFORMED_CLAIMS';
    ELSIF (v_claims ->> 'aud') IS DISTINCT FROM 'openguard' THEN
      v_reason := 'WRONG_AUDIENCE';
    ELSIF v_iat > v_now + c_skew THEN
      v_reason := 'NOT_YET_VALID';
    ELSIF v_exp <= v_now THEN
      v_reason := 'EXPIRED';
    ELSIF v_exp <= v_iat OR v_exp - v_iat > c_max_lifetime THEN
      v_reason := 'LIFETIME_NOT_PERMITTED';
    ELSIF EXISTS (SELECT 1 FROM og_core.token_use WHERE jti = v_jti) THEN
      v_reason := 'REPLAYED';
    ELSE
      SELECT p.role_code INTO v_role FROM og_core.principal p WHERE p.principal_id = v_sub;
      IF NOT FOUND THEN
        v_reason := 'UNKNOWN_PRINCIPAL';
      ELSIF EXISTS (SELECT 1 FROM og_core.auth_assertion a
                     WHERE a.xact_id = pg_current_xact_id_if_assigned()) THEN
        v_reason := 'TRANSACTION_ALREADY_AUTHENTICATED';
      END IF;
    END IF;
  END IF;

  -- Denials are logged and returned, not raised (raising would roll back the record).
  -- Nothing unverified is attributed: the actor of a denial is UNKNOWN.
  IF v_reason IS NOT NULL THEN
    PERFORM og_audit.append_event('AUTH_EVENT', NULL, 'UNKNOWN',
      jsonb_strip_nulls(jsonb_build_object(
        'token_sha256',     CASE WHEN p_token IS NOT NULL THEN og_core.sha256_hex(p_token) END,
        'key_id',           CASE WHEN v_shape THEN v_kid END,
        'claimed_principal', CASE WHEN v_reason NOT IN ('MALFORMED_TOKEN', 'MALFORMED_CONTEXT', 'UNKNOWN_OR_RETIRED_KEY',
                                                        'BAD_SIGNATURE', 'MALFORMED_CLAIMS') THEN v_sub END,
        'source_context',   CASE WHEN og_core.is_bounded_context(p_source_context) THEN p_source_context END,
        'resource_scope',   CASE WHEN og_core.is_bounded_context(p_resource_scope) THEN p_resource_scope END))
      || jsonb_build_object('identity', 'SIGNED', 'outcome', 'DENIED', 'reason', v_reason));
    RETURN false;
  END IF;

  INSERT INTO og_core.token_use (jti, key_id, principal_id, expires_at)
  VALUES (v_jti, v_kid, v_sub, to_timestamp(v_exp::double precision));
  INSERT INTO og_core.auth_assertion (xact_id, principal_id, auth_method, token_jti)
  VALUES (pg_current_xact_id(), v_sub, v_mth, v_jti);

  PERFORM og_audit.append_event('AUTH_EVENT', NULL, v_sub,
    jsonb_build_object(
      'principal_id', v_sub, 'auth_method', v_mth, 'role_asserted', v_role,
      'outcome', 'GRANTED', 'identity', 'SIGNED', 'key_id', v_kid, 'jti', v_jti,
      'source_context', p_source_context, 'resource_scope', p_resource_scope));
  RETURN true;
END
$$;
