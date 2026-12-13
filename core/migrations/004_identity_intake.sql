-- 004 · Pseudonymisation boundary, Session_UUID lifecycle, structured intake (GRD-03).
--
-- Identifiers live in og_ident, a schema the guidance plane has no USAGE on.
-- Intake lives in og_core as typed values keyed on Session_UUID. Crossing the
-- boundary is a privilege error, not a code-review finding.

-- Session_UUID is a cryptographically random v4 UUID (gen_random_uuid). It is
-- never derived from an identifier, so it cannot be reversed or correlated
-- across sessions.
CREATE TABLE og_core.session (
  session_uuid  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  registered_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER session_append_only
  BEFORE UPDATE OR DELETE ON og_core.session
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

CREATE TABLE og_ident.subject_identity (
  session_uuid uuid PRIMARY KEY REFERENCES og_core.session,
  identifiers  jsonb NOT NULL CHECK (jsonb_typeof(identifiers) = 'object')
);
COMMENT ON TABLE og_ident.subject_identity IS
  'Direct identifiers (name, NHS number, date of birth, contact details). Readable only through '
  'og_ident.reidentify(), which is separately authorised and logs an AUTH_EVENT.';
CREATE TRIGGER subject_identity_append_only
  BEFORE UPDATE OR DELETE ON og_ident.subject_identity
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

CREATE TABLE og_core.intake_value (
  session_uuid uuid  NOT NULL REFERENCES og_core.session,
  attribute    text  NOT NULL REFERENCES og_core.intake_attribute,
  value        jsonb NOT NULL,
  PRIMARY KEY (session_uuid, attribute)
);

CREATE FUNCTION og_core.intake_value_valid(p_attr og_core.intake_attribute, p_value jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  n numeric;
BEGIN
  IF p_value IS NULL THEN
    RETURN false;
  END IF;
  CASE p_attr.value_type
    WHEN 'BOOLEAN' THEN
      RETURN jsonb_typeof(p_value) = 'boolean';
    WHEN 'ENUM' THEN
      RETURN jsonb_typeof(p_value) = 'string' AND (p_value #>> '{}') = ANY (p_attr.enum_values);
    WHEN 'INTEGER', 'NUMERIC' THEN
      IF jsonb_typeof(p_value) <> 'number' THEN
        RETURN false;
      END IF;
      n := (p_value #>> '{}')::numeric;
      IF p_attr.value_type = 'INTEGER' AND n <> trunc(n) THEN
        RETURN false;
      END IF;
      RETURN (p_attr.min_value IS NULL OR n >= p_attr.min_value)
         AND (p_attr.max_value IS NULL OR n <= p_attr.max_value);
  END CASE;
  RETURN false;
END
$$;

CREATE FUNCTION og_core.guard_intake_value() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_attr og_core.intake_attribute;
BEGIN
  SELECT * INTO v_attr FROM og_core.intake_attribute WHERE attribute = NEW.attribute;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'OG050',
      MESSAGE = format('intake attribute %L is not declared in the intake schema', NEW.attribute);
  END IF;
  IF NOT og_core.intake_value_valid(v_attr, NEW.value) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG050',
      MESSAGE = format('intake value %s is not a valid %s for attribute %s', NEW.value, v_attr.value_type, NEW.attribute);
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER intake_value_guard
  BEFORE INSERT ON og_core.intake_value
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_intake_value();
CREATE TRIGGER intake_value_append_only
  BEFORE UPDATE OR DELETE ON og_core.intake_value
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

-- The structured intake record of a session as one JSON object.
CREATE FUNCTION og_core.intake_record(p_session uuid) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT coalesce(jsonb_object_agg(v.attribute, v.value), '{}'::jsonb)
    FROM og_core.intake_value v
   WHERE v.session_uuid = p_session
$$;

CREATE FUNCTION og_core.sha256_hex(p_text text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT encode(sha256(convert_to(p_text, 'UTF8')), 'hex')
$$;

-- Arrival: the single write path for sessions, identifiers and intake.
-- The ledger receives the Session_UUID and a hash of the intake, never an identifier.
CREATE FUNCTION og_core.register_arrival(p_identifiers jsonb, p_intake jsonb) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_session uuid;
BEGIN
  IF p_identifiers IS NULL OR jsonb_typeof(p_identifiers) <> 'object' THEN
    RAISE EXCEPTION USING ERRCODE = 'OG050', MESSAGE = 'identifiers must be a JSON object';
  END IF;
  IF p_intake IS NULL OR jsonb_typeof(p_intake) <> 'object' THEN
    RAISE EXCEPTION USING ERRCODE = 'OG050', MESSAGE = 'intake must be a JSON object of declared attributes';
  END IF;

  INSERT INTO og_core.session DEFAULT VALUES RETURNING session_uuid INTO v_session;
  INSERT INTO og_ident.subject_identity (session_uuid, identifiers) VALUES (v_session, p_identifiers);
  INSERT INTO og_core.intake_value (session_uuid, attribute, value)
    SELECT v_session, e.key, e.value FROM jsonb_each(p_intake) e;

  PERFORM og_audit.append_event('ARRIVAL_REGISTERED', v_session, og_core.actor(),
    jsonb_build_object(
      'intake_hash', og_core.sha256_hex(og_audit.canonical_json(og_core.intake_record(v_session))),
      'attribute_count', (SELECT count(*) FROM jsonb_object_keys(p_intake))));
  RETURN v_session;
END
$$;

-- Re-identification: a separately authorised, separately audited join, outside
-- the guidance plane. Every attempt, granted or denied, writes an AUTH_EVENT.
-- The purpose is a code, not free text, so the ledger cannot absorb identifiers
-- typed into a purpose field.
CREATE FUNCTION og_ident.reidentify(p_session uuid, p_purpose text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_principal text := og_core.current_principal();
  v_outcome   text;
  v_ids       jsonb;
BEGIN
  IF v_principal IS NULL THEN
    v_outcome := 'DENIED_UNAUTHENTICATED';
  ELSIF NOT og_core.has_authority(v_principal, 'REIDENTIFY') THEN
    v_outcome := 'DENIED_NO_AUTHORITY';
  ELSIF p_purpose IS NULL OR p_purpose !~ '^[A-Z][A-Z0-9_]{2,39}$' THEN
    v_outcome := 'DENIED_INVALID_PURPOSE';
  ELSE
    SELECT s.identifiers INTO v_ids FROM og_ident.subject_identity s WHERE s.session_uuid = p_session;
    v_outcome := CASE WHEN FOUND THEN 'GRANTED' ELSE 'NOT_FOUND' END;
  END IF;

  PERFORM og_audit.append_event('AUTH_EVENT', p_session, coalesce(v_principal, 'DBROLE:' || session_user),
    jsonb_build_object(
      'event', 'REIDENTIFICATION_JOIN',
      'principal_id', v_principal,
      'outcome', v_outcome,
      'purpose', CASE WHEN p_purpose ~ '^[A-Z][A-Z0-9_]{2,39}$' THEN p_purpose END,
      'resource_scope', 'og_ident.subject_identity'));
  RETURN v_ids;
END
$$;
