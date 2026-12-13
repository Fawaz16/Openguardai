-- 003 · Principals, authentication, authority matrix, and governed content.
--
-- Governed content is what a Domain Pack supplies (GRD-06 rule 2): the intake
-- schema, the red-flag rule set, the closed approved-procedure library, the
-- resource classes and their ratios, and the HITL authority matrix. Engineering
-- roles cannot write any of it; every change is ledgered as GOVERNANCE_CHANGE.

-- ---------------------------------------------------------------------------
-- Principals and the authority matrix
-- ---------------------------------------------------------------------------
CREATE TABLE og_core.principal (
  principal_id             text PRIMARY KEY CHECK (principal_id ~ '^[A-Za-z0-9_.:-]{1,64}$'),
  kind                     text NOT NULL CHECK (kind IN ('HUMAN', 'SERVICE')),
  role_code                text NOT NULL CHECK (role_code ~ '^[A-Z][A-Z0-9_]{0,39}$'),
  registration_ref         text CHECK (registration_ref ~ '^[A-Za-z0-9_.:/-]{1,64}$'),
  registration_valid_until date,
  -- A service account carries no professional registration, so it can never
  -- satisfy a sign-off (GRD-04).
  CHECK (kind = 'HUMAN' OR (registration_ref IS NULL AND registration_valid_until IS NULL))
);

CREATE TABLE og_core.authority (
  role_code    text NOT NULL CHECK (role_code ~ '^[A-Z][A-Z0-9_]{0,39}$'),
  action_class text NOT NULL CHECK (action_class ~ '^[A-Z][A-Z0-9_]{0,39}$'),
  PRIMARY KEY (role_code, action_class)
);
COMMENT ON TABLE og_core.authority IS
  'HITL authority matrix: which role may perform which action class. Reserved classes: '
  'GOVERNANCE_APPROVE, REIDENTIFY, RESOURCE_CONFIRM. Procedure action classes are pack-defined.';

-- ---------------------------------------------------------------------------
-- Authentication binding
--
-- The database cannot verify a smartcard. The identity provider (in the NHS,
-- CIS2) does that, and the control plane then calls og_core.authenticate().
-- What the database guarantees: the assertion is ledgered as AUTH_EVENT; it is
-- bound to exactly one transaction; one transaction carries at most one
-- principal; and a session cannot forge it by setting a configuration variable,
-- because the binding is a row no application role can insert directly.
-- ---------------------------------------------------------------------------
CREATE TABLE og_core.auth_assertion (
  xact_id      xid8 PRIMARY KEY,
  principal_id text NOT NULL REFERENCES og_core.principal,
  auth_method  text NOT NULL,
  asserted_at  timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER auth_assertion_append_only
  BEFORE UPDATE OR DELETE ON og_core.auth_assertion
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

CREATE FUNCTION og_core.current_principal() RETURNS text
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT a.principal_id
    FROM og_core.auth_assertion a
   WHERE a.xact_id = pg_current_xact_id_if_assigned()
$$;

CREATE FUNCTION og_core.actor() RETURNS text
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT coalesce(og_core.current_principal(), 'DBROLE:' || session_user)
$$;

CREATE FUNCTION og_core.has_authority(p_principal text, p_action_class text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
      FROM og_core.principal p
      JOIN og_core.authority a ON a.role_code = p.role_code
     WHERE p.principal_id = p_principal
       AND a.action_class = p_action_class)
$$;

CREATE FUNCTION og_core.authenticate(
  p_principal text, p_method text,
  p_source_context text DEFAULT NULL, p_resource_scope text DEFAULT NULL
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_role   text;
  v_reason text;
BEGIN
  SELECT p.role_code INTO v_role FROM og_core.principal p WHERE p.principal_id = p_principal;
  IF NOT FOUND THEN
    v_reason := 'UNKNOWN_PRINCIPAL';
  ELSIF p_method IS NULL OR p_method = '' THEN
    v_reason := 'NO_AUTH_METHOD';
  ELSIF EXISTS (SELECT 1 FROM og_core.auth_assertion a
                 WHERE a.xact_id = pg_current_xact_id_if_assigned()) THEN
    v_reason := 'TRANSACTION_ALREADY_AUTHENTICATED';
  END IF;

  -- A denial is logged and returned, not raised: raising would roll back the
  -- AUTH_EVENT recording the denial.
  IF v_reason IS NOT NULL THEN
    PERFORM og_audit.append_event('AUTH_EVENT', NULL, coalesce(nullif(p_principal, ''), 'UNKNOWN'),
      jsonb_build_object(
        'principal_id', p_principal, 'auth_method', p_method, 'role_asserted', v_role,
        'outcome', 'DENIED', 'reason', v_reason,
        'source_context', p_source_context, 'resource_scope', p_resource_scope));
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

-- Returns the authenticated principal if it holds GOVERNANCE_APPROVE; raises otherwise.
CREATE FUNCTION og_core.require_governance_approver() RETURNS text
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_principal text := og_core.current_principal();
BEGIN
  IF v_principal IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = 'OG070',
      MESSAGE = 'governance approval requires an authenticated principal in this transaction';
  END IF;
  IF NOT og_core.has_authority(v_principal, 'GOVERNANCE_APPROVE') THEN
    RAISE EXCEPTION USING ERRCODE = 'OG060',
      MESSAGE = format('principal %s does not hold GOVERNANCE_APPROVE', v_principal);
  END IF;
  RETURN v_principal;
END
$$;

-- ---------------------------------------------------------------------------
-- Intake schema (Cause C, doc 01 §1.3): intake is typed and machine-evaluable.
-- There is deliberately no TEXT type. Free text cannot be stored in an intake
-- record, so identifiers cannot be smuggled through it into the guidance plane.
-- ---------------------------------------------------------------------------
CREATE FUNCTION og_core.valid_enum_values(v text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT v IS NULL
      OR (cardinality(v) > 0
          AND NOT EXISTS (SELECT 1 FROM unnest(v) x WHERE x IS NULL OR x !~ '^[A-Z0-9_]{1,40}$'))
$$;

CREATE TABLE og_core.intake_attribute (
  attribute   text PRIMARY KEY CHECK (attribute ~ '^[a-z][a-z0-9_]{0,62}$'),
  value_type  text NOT NULL CHECK (value_type IN ('BOOLEAN', 'INTEGER', 'NUMERIC', 'ENUM')),
  enum_values text[] CHECK (og_core.valid_enum_values(enum_values)),
  min_value   numeric,
  max_value   numeric,
  projected   boolean NOT NULL DEFAULT false,
  CHECK ((value_type = 'ENUM') = (enum_values IS NOT NULL)),
  CHECK (value_type IN ('INTEGER', 'NUMERIC') OR (min_value IS NULL AND max_value IS NULL)),
  CHECK (min_value IS NULL OR max_value IS NULL OR min_value <= max_value)
);
COMMENT ON COLUMN og_core.intake_attribute.projected IS
  'True only for attributes permitted across the pseudonymisation boundary (GRD-03).';
CREATE TRIGGER intake_attribute_append_only
  BEFORE UPDATE OR DELETE ON og_core.intake_attribute
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

-- ---------------------------------------------------------------------------
-- Resource classes and ratios (GRD-05). Ratio NULL means unset, and an unset
-- ratio refuses allocation: there is no permissive default.
-- ---------------------------------------------------------------------------
CREATE TABLE og_core.resource_class (
  class_code          text PRIMARY KEY CHECK (class_code ~ '^[A-Z][A-Z0-9_]{0,39}$'),
  staff_qualification text NOT NULL CHECK (staff_qualification ~ '^[A-Z][A-Z0-9_]{0,39}$'),
  ratio               integer CHECK (ratio > 0)
);

CREATE FUNCTION og_core.guard_resource_class() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.class_code <> OLD.class_code OR NEW.staff_qualification <> OLD.staff_qualification THEN
    RAISE EXCEPTION USING ERRCODE = 'OG042',
      MESSAGE = 'resource classes are non-fungible: class code and staff qualification are immutable';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER resource_class_guard
  BEFORE UPDATE ON og_core.resource_class
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_resource_class();
CREATE TRIGGER resource_class_no_delete
  BEFORE DELETE ON og_core.resource_class
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

-- ---------------------------------------------------------------------------
-- Closed approved-procedure library (GRD-01). The guidance plane may only name
-- a row of this table; a foreign key makes any other value non-persistable.
-- Governed attributes (in Domain Pack #1: dose, route, rate) are authored here
-- by governance and read from here. No code path generates them.
-- ---------------------------------------------------------------------------
CREATE TABLE og_core.approved_procedure (
  procedure_id            text    NOT NULL CHECK (procedure_id ~ '^[A-Z][A-Z0-9_-]{0,63}$'),
  version                 integer NOT NULL CHECK (version > 0),
  status                  text    NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'RETIRED')),
  action_class            text    NOT NULL CHECK (action_class ~ '^[A-Z][A-Z0-9_]{0,39}$'),
  required_resource_class text    NOT NULL REFERENCES og_core.resource_class,
  governed_attributes     jsonb   NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(governed_attributes) = 'object'),
  approved_by             text    NOT NULL REFERENCES og_core.principal,
  approved_at             timestamptz NOT NULL,
  PRIMARY KEY (procedure_id, version)
);

CREATE FUNCTION og_core.guard_approved_procedure() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_approver text := og_core.require_governance_approver();
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.status      := 'ACTIVE';
    NEW.approved_by := v_approver;
    NEW.approved_at := clock_timestamp();
    RETURN NEW;
  END IF;
  -- UPDATE: the only permitted change is retirement. Content is immutable;
  -- a changed procedure is a new version.
  IF (NEW.procedure_id, NEW.version, NEW.action_class, NEW.required_resource_class,
      NEW.governed_attributes, NEW.approved_by, NEW.approved_at)
     IS DISTINCT FROM
     (OLD.procedure_id, OLD.version, OLD.action_class, OLD.required_resource_class,
      OLD.governed_attributes, OLD.approved_by, OLD.approved_at)
     OR NOT (OLD.status = 'ACTIVE' AND NEW.status = 'RETIRED') THEN
    RAISE EXCEPTION USING ERRCODE = 'OG060',
      MESSAGE = 'approved procedures are immutable; the only permitted change is ACTIVE -> RETIRED',
      HINT    = 'Publish a new version instead.';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER approved_procedure_guard
  BEFORE INSERT OR UPDATE ON og_core.approved_procedure
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_approved_procedure();
CREATE TRIGGER approved_procedure_no_delete
  BEFORE DELETE ON og_core.approved_procedure
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

-- Structured reason codes for OVERRIDE and REJECT (GRD-04).
CREATE TABLE og_core.reason_code (
  code        text PRIMARY KEY CHECK (code ~ '^[A-Z][A-Z0-9_]{0,39}$'),
  description text NOT NULL
);
CREATE TRIGGER reason_code_append_only
  BEFORE UPDATE OR DELETE ON og_core.reason_code
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

-- ---------------------------------------------------------------------------
-- Red-flag rule sets (GRD-02). Versioned and change-controlled. A rule set is
-- editable only while DRAFT; it becomes ACTIVE only by the act of an
-- authenticated principal holding GOVERNANCE_APPROVE; at most one is ACTIVE.
-- ---------------------------------------------------------------------------
CREATE TABLE og_core.rule_set (
  rule_set_id  text PRIMARY KEY CHECK (rule_set_id ~ '^[A-Za-z0-9_.-]{1,64}$'),
  status       text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'ACTIVE', 'RETIRED')),
  approved_by  text REFERENCES og_core.principal,
  approved_at  timestamptz,
  content_hash bytea,
  CHECK (status = 'DRAFT' OR (approved_by IS NOT NULL AND approved_at IS NOT NULL AND content_hash IS NOT NULL))
);
CREATE UNIQUE INDEX rule_set_one_active ON og_core.rule_set ((true)) WHERE status = 'ACTIVE';

CREATE TABLE og_core.rule (
  rule_set_id      text  NOT NULL REFERENCES og_core.rule_set,
  rule_id          text  NOT NULL CHECK (rule_id ~ '^[A-Za-z0-9_.-]{1,64}$'),
  attribute        text  NOT NULL REFERENCES og_core.intake_attribute,
  operator         text  NOT NULL CHECK (operator IN ('EQ', 'NEQ', 'GT', 'GTE', 'LT', 'LTE', 'IN')),
  operand          jsonb NOT NULL,
  escalation_route text  NOT NULL CHECK (escalation_route ~ '^[A-Z][A-Z0-9_]{0,63}$'),
  PRIMARY KEY (rule_set_id, rule_id)
);
COMMENT ON TABLE og_core.rule IS
  'A rule FIRES (red flag present) when "attribute operator operand" holds, or when the '
  'attribute is absent: a red flag that cannot be positively excluded is treated as present.';

CREATE FUNCTION og_core.rule_operand_valid(p_attr og_core.intake_attribute, p_op text, p_operand jsonb)
RETURNS boolean
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_elem jsonb;
BEGIN
  IF p_op = 'IN' THEN
    IF jsonb_typeof(p_operand) <> 'array' OR jsonb_array_length(p_operand) = 0 THEN
      RETURN false;
    END IF;
    IF p_attr.value_type = 'BOOLEAN' THEN
      RETURN false;
    END IF;
    FOR v_elem IN SELECT e FROM jsonb_array_elements(p_operand) e LOOP
      IF NOT og_core.rule_operand_valid(p_attr, 'EQ', v_elem) THEN
        RETURN false;
      END IF;
    END LOOP;
    RETURN true;
  END IF;

  CASE p_attr.value_type
    WHEN 'BOOLEAN' THEN
      RETURN p_op IN ('EQ', 'NEQ') AND jsonb_typeof(p_operand) = 'boolean';
    WHEN 'INTEGER', 'NUMERIC' THEN
      RETURN jsonb_typeof(p_operand) = 'number';
    WHEN 'ENUM' THEN
      RETURN p_op IN ('EQ', 'NEQ')
         AND jsonb_typeof(p_operand) = 'string'
         AND (p_operand #>> '{}') = ANY (p_attr.enum_values);
  END CASE;
  RETURN false;
END
$$;

CREATE FUNCTION og_core.guard_rule() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_status text;
  v_attr   og_core.intake_attribute;
BEGIN
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    SELECT status INTO v_status FROM og_core.rule_set WHERE rule_set_id = OLD.rule_set_id;
    IF v_status <> 'DRAFT' THEN
      RAISE EXCEPTION USING ERRCODE = 'OG060',
        MESSAGE = format('rule set %s is %s; rules are editable only while DRAFT', OLD.rule_set_id, v_status);
    END IF;
  END IF;
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;

  SELECT status INTO v_status FROM og_core.rule_set WHERE rule_set_id = NEW.rule_set_id;
  IF v_status IS DISTINCT FROM 'DRAFT' THEN
    RAISE EXCEPTION USING ERRCODE = 'OG060',
      MESSAGE = format('rule set %s is %s; rules are editable only while DRAFT', NEW.rule_set_id, coalesce(v_status, 'missing'));
  END IF;

  SELECT * INTO v_attr FROM og_core.intake_attribute WHERE attribute = NEW.attribute;
  IF FOUND AND NOT og_core.rule_operand_valid(v_attr, NEW.operator, NEW.operand) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG061',
      MESSAGE = format('rule %s: operator %s with operand %s is not valid for %s attribute %s',
                       NEW.rule_id, NEW.operator, NEW.operand, v_attr.value_type, NEW.attribute);
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER rule_guard
  BEFORE INSERT OR UPDATE OR DELETE ON og_core.rule
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_rule();

CREATE FUNCTION og_core.guard_rule_set() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'DRAFT' OR NEW.approved_by IS NOT NULL OR NEW.approved_at IS NOT NULL
       OR NEW.content_hash IS NOT NULL THEN
      RAISE EXCEPTION USING ERRCODE = 'OG060',
        MESSAGE = 'a rule set is created as DRAFT and activated only by og_core.activate_rule_set()';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.rule_set_id <> OLD.rule_set_id
     OR NOT ((OLD.status = 'DRAFT' AND NEW.status = 'ACTIVE')
          OR (OLD.status = 'ACTIVE' AND NEW.status = 'RETIRED'))
     OR (OLD.status <> 'DRAFT'
         AND (NEW.approved_by, NEW.approved_at, NEW.content_hash)
             IS DISTINCT FROM (OLD.approved_by, OLD.approved_at, OLD.content_hash)) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG060',
      MESSAGE = format('illegal rule set change %s -> %s', OLD.status, NEW.status);
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER rule_set_guard
  BEFORE INSERT OR UPDATE ON og_core.rule_set
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_rule_set();
CREATE TRIGGER rule_set_no_delete
  BEFORE DELETE ON og_core.rule_set
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

-- Content hash of a rule set: SHA-256 over the canonical serialisation of its
-- rules, ordered by rule_id. Recorded with every evaluation.
CREATE FUNCTION og_core.rule_set_content_hash(p_rule_set text) RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT sha256(convert_to(og_audit.canonical_json(coalesce(
           jsonb_agg(jsonb_build_object(
             'rule_id', r.rule_id, 'attribute', r.attribute, 'operator', r.operator,
             'operand', r.operand, 'escalation_route', r.escalation_route)
           ORDER BY r.rule_id COLLATE "C"),
           '[]'::jsonb)), 'UTF8'))
    FROM og_core.rule r
   WHERE r.rule_set_id = p_rule_set
$$;

CREATE FUNCTION og_core.activate_rule_set(p_rule_set text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_approver text := og_core.require_governance_approver();
  v_status   text;
BEGIN
  SELECT status INTO v_status FROM og_core.rule_set WHERE rule_set_id = p_rule_set FOR UPDATE;
  IF v_status IS DISTINCT FROM 'DRAFT' THEN
    RAISE EXCEPTION USING ERRCODE = 'OG060',
      MESSAGE = format('rule set %s is %s; only a DRAFT can be activated', p_rule_set, coalesce(v_status, 'missing'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM og_core.rule WHERE rule_set_id = p_rule_set) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG060',
      MESSAGE = format('rule set %s has no rules; an empty firewall would pass everything', p_rule_set);
  END IF;

  UPDATE og_core.rule_set SET status = 'RETIRED' WHERE status = 'ACTIVE';
  UPDATE og_core.rule_set
     SET status = 'ACTIVE', approved_by = v_approver, approved_at = clock_timestamp(),
         content_hash = og_core.rule_set_content_hash(p_rule_set)
   WHERE rule_set_id = p_rule_set;
END
$$;

CREATE FUNCTION og_core.retire_rule_set(p_rule_set text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM og_core.require_governance_approver();
  UPDATE og_core.rule_set SET status = 'RETIRED' WHERE rule_set_id = p_rule_set AND status = 'ACTIVE';
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'OG060', MESSAGE = format('rule set %s is not ACTIVE', p_rule_set);
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- Every governance change is ledgered, whatever path made it.
-- ---------------------------------------------------------------------------
CREATE FUNCTION og_core.ledger_governance_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM og_audit.append_event('GOVERNANCE_CHANGE', NULL, og_core.actor(),
    jsonb_build_object(
      'table', TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME,
      'operation', TG_OP,
      'row', CASE WHEN TG_OP = 'DELETE' THEN to_jsonb(OLD) ELSE to_jsonb(NEW) END,
      'previous', CASE WHEN TG_OP = 'UPDATE' THEN to_jsonb(OLD) END));
  RETURN NULL;
END
$$;

CREATE TRIGGER principal_ledger          AFTER INSERT OR UPDATE OR DELETE ON og_core.principal          FOR EACH ROW EXECUTE FUNCTION og_core.ledger_governance_change();
CREATE TRIGGER authority_ledger          AFTER INSERT OR UPDATE OR DELETE ON og_core.authority          FOR EACH ROW EXECUTE FUNCTION og_core.ledger_governance_change();
CREATE TRIGGER intake_attribute_ledger   AFTER INSERT ON og_core.intake_attribute                       FOR EACH ROW EXECUTE FUNCTION og_core.ledger_governance_change();
CREATE TRIGGER resource_class_ledger     AFTER INSERT OR UPDATE ON og_core.resource_class               FOR EACH ROW EXECUTE FUNCTION og_core.ledger_governance_change();
CREATE TRIGGER approved_procedure_ledger AFTER INSERT OR UPDATE ON og_core.approved_procedure           FOR EACH ROW EXECUTE FUNCTION og_core.ledger_governance_change();
CREATE TRIGGER reason_code_ledger        AFTER INSERT ON og_core.reason_code                            FOR EACH ROW EXECUTE FUNCTION og_core.ledger_governance_change();
CREATE TRIGGER rule_set_ledger           AFTER INSERT OR UPDATE ON og_core.rule_set                     FOR EACH ROW EXECUTE FUNCTION og_core.ledger_governance_change();
CREATE TRIGGER rule_ledger               AFTER INSERT OR UPDATE OR DELETE ON og_core.rule               FOR EACH ROW EXECUTE FUNCTION og_core.ledger_governance_change();

-- Principals are never deleted (they are referenced by permanent attribution),
-- and identity and kind never change.
CREATE FUNCTION og_core.guard_principal() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.principal_id <> OLD.principal_id OR NEW.kind <> OLD.kind THEN
    RAISE EXCEPTION USING ERRCODE = 'OG060', MESSAGE = 'principal identity and kind are immutable';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER principal_guard
  BEFORE UPDATE ON og_core.principal
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_principal();
CREATE TRIGGER principal_no_delete
  BEFORE DELETE ON og_core.principal
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();
