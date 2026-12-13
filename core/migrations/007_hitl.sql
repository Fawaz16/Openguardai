-- 007 · Mandatory human-in-the-loop sign-off (GRD-04) and actions.
--
-- An action carries a NOT NULL foreign key to an actionable sign-off. An action
-- without sign-off is not discouraged; it is not insertable.
--
-- A sign-off is satisfiable only by an authenticated HUMAN principal holding a
-- current professional registration and the authority for the procedure's
-- action class. There is no service account, batch job, administrative role or
-- break-glass path that satisfies it: the checks run in a trigger, so they bind
-- the owner role and superusers too.
--
-- Per-session and per-authentication: one terminal decision per session, and
-- one decision per authentication. Bulk, blanket, standing and retrospective
-- sign-off are structurally impossible.

CREATE TABLE og_core.hitl_decision (
  decision_id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  session_uuid               uuid    NOT NULL UNIQUE REFERENCES og_core.session,
  inference_id               bigint  NOT NULL REFERENCES og_core.ai_inference,
  principal_id               text    NOT NULL REFERENCES og_core.principal,
  registration_ref           text    NOT NULL,
  role_code                  text    NOT NULL,
  auth_xact                  xid8    NOT NULL UNIQUE REFERENCES og_core.auth_assertion,
  verdict                    text    NOT NULL CHECK (verdict IN ('ACCEPT', 'OVERRIDE', 'REJECT', 'ESCALATE')),
  presented_procedure_id     text    NOT NULL,
  presented_procedure_version integer NOT NULL,
  procedure_id               text,
  procedure_version          integer,
  reason_code                text    REFERENCES og_core.reason_code,
  decided_at                 timestamptz NOT NULL,
  dwell_ms                   bigint  NOT NULL CHECK (dwell_ms >= 0),
  FOREIGN KEY (presented_procedure_id, presented_procedure_version) REFERENCES og_core.approved_procedure,
  FOREIGN KEY (procedure_id, procedure_version) REFERENCES og_core.approved_procedure,
  CHECK ((verdict IN ('ACCEPT', 'OVERRIDE')) = (procedure_id IS NOT NULL AND procedure_version IS NOT NULL)),
  CHECK (verdict NOT IN ('OVERRIDE', 'REJECT') OR reason_code IS NOT NULL)
);
COMMENT ON COLUMN og_core.hitl_decision.dwell_ms IS
  'Server-computed time from inference to decision. Makes rubber-stamping visible (doc 01 §4.3).';

CREATE FUNCTION og_core.guard_hitl_decision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_principal text := og_core.current_principal();
  v_p         og_core.principal;
  v_i         og_core.ai_inference;
  v_presented og_core.approved_procedure;
  v_actioned  og_core.approved_procedure;
BEGIN
  IF v_principal IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = 'OG070',
      MESSAGE = 'sign-off requires an authenticated principal in this transaction';
  END IF;
  IF NEW.principal_id IS DISTINCT FROM v_principal THEN
    RAISE EXCEPTION USING ERRCODE = 'OG070',
      MESSAGE = format('sign-off names %s but the transaction is authenticated as %s', NEW.principal_id, v_principal);
  END IF;

  SELECT * INTO v_p FROM og_core.principal WHERE principal_id = v_principal;
  IF v_p.kind <> 'HUMAN' THEN
    RAISE EXCEPTION USING ERRCODE = 'OG030', MESSAGE = 'only a human principal can sign off';
  END IF;
  IF v_p.registration_ref IS NULL OR v_p.registration_valid_until IS NULL
     OR v_p.registration_valid_until < current_date THEN
    RAISE EXCEPTION USING ERRCODE = 'OG030',
      MESSAGE = format('principal %s has no current professional registration', v_principal);
  END IF;

  SELECT * INTO v_i FROM og_core.ai_inference WHERE inference_id = NEW.inference_id;
  IF NOT FOUND OR v_i.session_uuid <> NEW.session_uuid THEN
    RAISE EXCEPTION USING ERRCODE = 'OG030', MESSAGE = 'the inference does not belong to this session';
  END IF;
  IF og_core.is_stopped(NEW.session_uuid) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG011', MESSAGE = 'session is hard-stopped';
  END IF;

  -- Attribution comes from the principal record, never from the caller.
  NEW.registration_ref            := v_p.registration_ref;
  NEW.role_code                   := v_p.role_code;
  NEW.auth_xact                   := pg_current_xact_id();
  NEW.presented_procedure_id      := v_i.procedure_id;
  NEW.presented_procedure_version := v_i.procedure_version;

  SELECT * INTO v_presented FROM og_core.approved_procedure
   WHERE procedure_id = v_i.procedure_id AND version = v_i.procedure_version;
  IF NOT og_core.has_authority(v_principal, v_presented.action_class) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG030',
      MESSAGE = format('role %s holds no authority for action class %s', v_p.role_code, v_presented.action_class);
  END IF;

  IF NEW.verdict = 'ACCEPT' THEN
    IF v_i.injection_detected THEN
      RAISE EXCEPTION USING ERRCODE = 'OG030',
        MESSAGE = 'a candidate flagged for prompt injection cannot be ACCEPTed; OVERRIDE, REJECT or ESCALATE';
    END IF;
    IF NEW.procedure_id IS NULL AND NEW.procedure_version IS NULL THEN
      NEW.procedure_id      := v_i.procedure_id;
      NEW.procedure_version := v_i.procedure_version;
    ELSIF (NEW.procedure_id, NEW.procedure_version) IS DISTINCT FROM (v_i.procedure_id, v_i.procedure_version) THEN
      RAISE EXCEPTION USING ERRCODE = 'OG030',
        MESSAGE = 'ACCEPT actions the presented procedure; to action a different one, OVERRIDE with a reason';
    END IF;
  ELSIF NEW.verdict = 'OVERRIDE' AND NEW.procedure_id IS NOT NULL THEN
    IF (NEW.procedure_id, NEW.procedure_version) IS NOT DISTINCT FROM (v_i.procedure_id, v_i.procedure_version) THEN
      RAISE EXCEPTION USING ERRCODE = 'OG030',
        MESSAGE = 'OVERRIDE must name a different approved procedure; to action the presented one, ACCEPT';
    END IF;
  END IF;

  IF NEW.procedure_id IS NOT NULL THEN
    SELECT * INTO v_actioned FROM og_core.approved_procedure
     WHERE procedure_id = NEW.procedure_id AND version = NEW.procedure_version;
    IF FOUND THEN
      IF v_actioned.status <> 'ACTIVE' THEN
        RAISE EXCEPTION USING ERRCODE = 'OG020',
          MESSAGE = format('procedure %s v%s is not active', NEW.procedure_id, NEW.procedure_version);
      END IF;
      IF NOT og_core.has_authority(v_principal, v_actioned.action_class) THEN
        RAISE EXCEPTION USING ERRCODE = 'OG030',
          MESSAGE = format('role %s holds no authority for action class %s', v_p.role_code, v_actioned.action_class);
      END IF;
    END IF;
  END IF;

  NEW.decided_at := clock_timestamp();
  NEW.dwell_ms   := floor(extract(epoch FROM (NEW.decided_at - v_i.inferred_at)) * 1000)::bigint;
  RETURN NEW;
END
$$;
CREATE TRIGGER hitl_decision_guard
  BEFORE INSERT ON og_core.hitl_decision
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_hitl_decision();
CREATE TRIGGER hitl_decision_append_only
  BEFORE UPDATE OR DELETE ON og_core.hitl_decision
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

CREATE FUNCTION og_core.ledger_hitl_decision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM og_audit.append_event('HITL_DECISION', NEW.session_uuid, NEW.principal_id,
    jsonb_build_object(
      'decision_id',                 NEW.decision_id,
      'inference_id',                NEW.inference_id,
      'principal_id',                NEW.principal_id,
      'registration_ref',            NEW.registration_ref,
      'role_code',                   NEW.role_code,
      'verdict',                     NEW.verdict,
      'presented_procedure_id',      NEW.presented_procedure_id,
      'presented_procedure_version', NEW.presented_procedure_version,
      'procedure_id',                NEW.procedure_id,
      'procedure_version',           NEW.procedure_version,
      'reason_code',                 NEW.reason_code,
      'dwell_ms',                    NEW.dwell_ms));
  RETURN NULL;
END
$$;
CREATE TRIGGER hitl_decision_ledger
  AFTER INSERT ON og_core.hitl_decision
  FOR EACH ROW EXECUTE FUNCTION og_core.ledger_hitl_decision();

-- The signer is always the authenticated principal of this transaction.
CREATE FUNCTION og_core.record_decision(
  p_session uuid, p_inference_id bigint, p_verdict text,
  p_procedure_id text DEFAULT NULL, p_procedure_version integer DEFAULT NULL,
  p_reason_code text DEFAULT NULL
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_id bigint;
BEGIN
  INSERT INTO og_core.hitl_decision
    (session_uuid, inference_id, principal_id, registration_ref, role_code, auth_xact, verdict,
     presented_procedure_id, presented_procedure_version, procedure_id, procedure_version,
     reason_code, decided_at, dwell_ms)
  VALUES
    -- Attribution, presented procedure, timing and auth binding are all
    -- overwritten by the guard trigger from authoritative sources.
    (p_session, p_inference_id, og_core.current_principal(), '-', '-', '0', p_verdict,
     '-', 0, p_procedure_id, p_procedure_version,
     p_reason_code, clock_timestamp(), 0)
  RETURNING decision_id INTO v_id;
  RETURN v_id;
END
$$;

-- ---------------------------------------------------------------------------
-- Actions
-- ---------------------------------------------------------------------------
CREATE TABLE og_core.action (
  action_id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  decision_id             bigint  NOT NULL UNIQUE REFERENCES og_core.hitl_decision,
  session_uuid            uuid    NOT NULL REFERENCES og_core.session,
  procedure_id            text    NOT NULL,
  procedure_version       integer NOT NULL,
  required_resource_class text    NOT NULL REFERENCES og_core.resource_class,
  committed_at            timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (procedure_id, procedure_version) REFERENCES og_core.approved_procedure
);

CREATE FUNCTION og_core.guard_action() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_d og_core.hitl_decision;
BEGIN
  IF NEW.decision_id IS NULL THEN
    RETURN NEW;  -- the NOT NULL constraint rejects it
  END IF;
  SELECT * INTO v_d FROM og_core.hitl_decision WHERE decision_id = NEW.decision_id;
  IF NOT FOUND THEN
    RETURN NEW;  -- the foreign key rejects it
  END IF;
  IF v_d.verdict NOT IN ('ACCEPT', 'OVERRIDE') THEN
    RAISE EXCEPTION USING ERRCODE = 'OG031',
      MESSAGE = format('decision %s is %s; only ACCEPT or OVERRIDE can be actioned', v_d.decision_id, v_d.verdict);
  END IF;
  IF og_core.is_stopped(v_d.session_uuid) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG011', MESSAGE = 'session is hard-stopped';
  END IF;
  -- Everything about the action derives from the signed decision.
  NEW.session_uuid      := v_d.session_uuid;
  NEW.procedure_id      := v_d.procedure_id;
  NEW.procedure_version := v_d.procedure_version;
  SELECT p.required_resource_class INTO NEW.required_resource_class
    FROM og_core.approved_procedure p
   WHERE p.procedure_id = v_d.procedure_id AND p.version = v_d.procedure_version;
  NEW.committed_at := clock_timestamp();
  RETURN NEW;
END
$$;
CREATE TRIGGER action_guard
  BEFORE INSERT ON og_core.action
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_action();
CREATE TRIGGER action_append_only
  BEFORE UPDATE OR DELETE ON og_core.action
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

CREATE FUNCTION og_core.ledger_action() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM og_audit.append_event('ACTION_COMMITTED', NEW.session_uuid, og_core.actor(),
    jsonb_build_object(
      'action_id',               NEW.action_id,
      'decision_id',             NEW.decision_id,
      'procedure_id',            NEW.procedure_id,
      'procedure_version',       NEW.procedure_version,
      'required_resource_class', NEW.required_resource_class));
  RETURN NULL;
END
$$;
CREATE TRIGGER action_ledger
  AFTER INSERT ON og_core.action
  FOR EACH ROW EXECUTE FUNCTION og_core.ledger_action();

CREATE FUNCTION og_core.commit_action(p_decision_id bigint) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_id bigint;
BEGIN
  INSERT INTO og_core.action (decision_id, session_uuid, procedure_id, procedure_version, required_resource_class)
  SELECT p_decision_id, d.session_uuid, coalesce(d.procedure_id, '-'), coalesce(d.procedure_version, 0), '-'
    FROM og_core.hitl_decision d
   WHERE d.decision_id = p_decision_id
  RETURNING action_id INTO v_id;
  IF v_id IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = 'OG031', MESSAGE = format('no decision %s', p_decision_id);
  END IF;
  RETURN v_id;
END
$$;
