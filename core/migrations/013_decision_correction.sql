-- 013 · Sign-off corrections (Phase 1 doc 02 §3.2(c); closes Core limit 5).
--
-- A signed decision is permanent (hitl_decision is append-only). A person who
-- signed wrongly needs a way to put the record right without rewriting it.
-- A correction is a new, append-only record that references the original
-- decision and, if there was one, the correction it supersedes. The effective
-- decision is the latest correction, or the original when there is none.
--
-- A correction is held to the same standard as a sign-off (GRD-04):
--   * an authenticated HUMAN principal with a current registration and the
--     authority for every action class involved; attribution from the
--     principal record, never from the caller
--   * a structured reason code, always
--   * ACCEPT means the presented candidate and is refused for a candidate
--     flagged for prompt injection; OVERRIDE names a different ACTIVE procedure
--   * it must change the effective decision (no no-op corrections)
--   * one signature per authentication: a transaction that signs a correction
--     cannot also sign a decision or a second correction, and vice versa
--
-- Corrections and actions:
--   * before an action is committed, og_core.commit_action() follows the
--     effective decision: a correction to REJECT or ESCALATE makes the session
--     non-actionable; a correction to a different procedure actions that one
--   * after an action is committed, the correction is still recorded (the
--     record must say what the person now decides) and flagged after_action.
--     It never silently reverses something that already happened in the
--     physical world: that follow-up is a human act.
--
-- Ledger: a correction is a HITL_DECISION event carrying correction_of, so the
-- KPIs, which read the first HITL_DECISION per session, keep measuring the
-- original sign-off, and corrections are counted separately.
--
-- New error code:  OG032  correction is invalid (no-op, wrong session or nothing to correct)

CREATE TABLE og_core.decision_correction (
  correction_id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  decision_id              bigint  NOT NULL REFERENCES og_core.hitl_decision,
  session_uuid             uuid    NOT NULL REFERENCES og_core.session,
  supersedes_correction_id bigint  REFERENCES og_core.decision_correction,
  principal_id             text    NOT NULL REFERENCES og_core.principal,
  registration_ref         text    NOT NULL,
  role_code                text    NOT NULL,
  auth_xact                xid8    NOT NULL UNIQUE REFERENCES og_core.auth_assertion,
  verdict                  text    NOT NULL CHECK (verdict IN ('ACCEPT', 'OVERRIDE', 'REJECT', 'ESCALATE')),
  procedure_id             text,
  procedure_version        integer,
  reason_code              text    NOT NULL REFERENCES og_core.reason_code,
  after_action             boolean NOT NULL,
  corrected_at             timestamptz NOT NULL,
  FOREIGN KEY (procedure_id, procedure_version) REFERENCES og_core.approved_procedure,
  CHECK ((verdict IN ('ACCEPT', 'OVERRIDE')) = (procedure_id IS NOT NULL AND procedure_version IS NOT NULL))
);
CREATE INDEX decision_correction_decision_idx ON og_core.decision_correction (decision_id, correction_id);

-- The decision in force: the latest correction, else the original.
CREATE FUNCTION og_core.effective_decision(p_decision_id bigint)
RETURNS TABLE (verdict text, procedure_id text, procedure_version integer, correction_id bigint)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT x.verdict, x.procedure_id, x.procedure_version, x.correction_id
    FROM (
      SELECT c.verdict, c.procedure_id, c.procedure_version, c.correction_id, 1 AS pri
        FROM og_core.decision_correction c
       WHERE c.decision_id = p_decision_id
      UNION ALL
      SELECT d.verdict, d.procedure_id, d.procedure_version, NULL::bigint, 0
        FROM og_core.hitl_decision d
       WHERE d.decision_id = p_decision_id
    ) x
   ORDER BY x.pri DESC, x.correction_id DESC NULLS LAST
   LIMIT 1
$$;

CREATE FUNCTION og_core.guard_decision_correction() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_principal text := og_core.current_principal();
  v_p         og_core.principal;
  v_d         og_core.hitl_decision;
  v_i         og_core.ai_inference;
  v_presented og_core.approved_procedure;
  v_actioned  og_core.approved_procedure;
  v_eff       record;
BEGIN
  IF v_principal IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = 'OG070',
      MESSAGE = 'a correction requires an authenticated principal in this transaction';
  END IF;
  IF NEW.principal_id IS DISTINCT FROM v_principal THEN
    RAISE EXCEPTION USING ERRCODE = 'OG070',
      MESSAGE = format('correction names %s but the transaction is authenticated as %s', NEW.principal_id, v_principal);
  END IF;

  SELECT * INTO v_p FROM og_core.principal WHERE principal_id = v_principal;
  IF v_p.kind <> 'HUMAN' THEN
    RAISE EXCEPTION USING ERRCODE = 'OG030', MESSAGE = 'only a human principal can correct a sign-off';
  END IF;
  IF v_p.registration_ref IS NULL OR v_p.registration_valid_until IS NULL
     OR v_p.registration_valid_until < current_date THEN
    RAISE EXCEPTION USING ERRCODE = 'OG030',
      MESSAGE = format('principal %s has no current professional registration', v_principal);
  END IF;

  -- One signature per authentication, across decisions and corrections.
  IF EXISTS (SELECT 1 FROM og_core.hitl_decision WHERE auth_xact = pg_current_xact_id()) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG030',
      MESSAGE = 'this authentication already signed a decision; a correction needs its own authentication';
  END IF;

  SELECT * INTO v_d FROM og_core.hitl_decision WHERE decision_id = NEW.decision_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'OG032', MESSAGE = format('no decision %s to correct', NEW.decision_id);
  END IF;
  IF og_core.is_stopped(v_d.session_uuid) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG011', MESSAGE = 'session is hard-stopped';
  END IF;
  SELECT * INTO v_i FROM og_core.ai_inference WHERE inference_id = v_d.inference_id;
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
        MESSAGE = 'ACCEPT means the presented procedure; to action a different one, OVERRIDE';
    END IF;
  ELSIF NEW.verdict = 'OVERRIDE' AND NEW.procedure_id IS NOT NULL
        AND (NEW.procedure_id, NEW.procedure_version) IS NOT DISTINCT FROM (v_i.procedure_id, v_i.procedure_version) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG030',
      MESSAGE = 'OVERRIDE must name a different approved procedure; to action the presented one, ACCEPT';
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

  -- Serialise corrections of one decision, then derive the chain from the record.
  PERFORM 1 FROM og_core.hitl_decision WHERE decision_id = NEW.decision_id FOR UPDATE;
  SELECT * INTO v_eff FROM og_core.effective_decision(NEW.decision_id);
  IF (v_eff.verdict, v_eff.procedure_id, v_eff.procedure_version)
     IS NOT DISTINCT FROM (NEW.verdict, NEW.procedure_id, NEW.procedure_version) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG032',
      MESSAGE = format('the decision in force is already %s; a correction must change it', NEW.verdict);
  END IF;

  NEW.session_uuid             := v_d.session_uuid;
  NEW.supersedes_correction_id := v_eff.correction_id;
  NEW.registration_ref         := v_p.registration_ref;
  NEW.role_code                := v_p.role_code;
  NEW.auth_xact                := pg_current_xact_id();
  NEW.after_action             := EXISTS (SELECT 1 FROM og_core.action a WHERE a.decision_id = NEW.decision_id);
  NEW.corrected_at             := clock_timestamp();
  RETURN NEW;
END
$$;
CREATE TRIGGER decision_correction_guard
  BEFORE INSERT ON og_core.decision_correction
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_decision_correction();
CREATE TRIGGER decision_correction_append_only
  BEFORE UPDATE OR DELETE ON og_core.decision_correction
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();
CREATE TRIGGER decision_correction_no_truncate
  BEFORE TRUNCATE ON og_core.decision_correction
  FOR EACH STATEMENT EXECUTE FUNCTION og_core.forbid_mutation();

CREATE FUNCTION og_core.ledger_decision_correction() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM og_audit.append_event('HITL_DECISION', NEW.session_uuid, NEW.principal_id,
    jsonb_build_object(
      'correction_id',            NEW.correction_id,
      'correction_of',            NEW.decision_id,
      'supersedes_correction_id', NEW.supersedes_correction_id,
      'principal_id',             NEW.principal_id,
      'registration_ref',         NEW.registration_ref,
      'role_code',                NEW.role_code,
      'verdict',                  NEW.verdict,
      'procedure_id',             NEW.procedure_id,
      'procedure_version',        NEW.procedure_version,
      'reason_code',              NEW.reason_code,
      'after_action',             NEW.after_action));
  RETURN NULL;
END
$$;
CREATE TRIGGER decision_correction_ledger
  AFTER INSERT ON og_core.decision_correction
  FOR EACH ROW EXECUTE FUNCTION og_core.ledger_decision_correction();

-- The reverse direction of "one signature per authentication": a decision may
-- not be signed by an authentication that already signed a correction.
CREATE FUNCTION og_core.guard_decision_after_correction() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM og_core.decision_correction WHERE auth_xact = pg_current_xact_id()) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG030',
      MESSAGE = 'this authentication already signed a correction; a decision needs its own authentication';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER hitl_decision_one_signature
  BEFORE INSERT ON og_core.hitl_decision
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_decision_after_correction();

-- The signer is the authenticated principal of this transaction.
CREATE FUNCTION og_core.correct_decision(
  p_decision_id bigint, p_verdict text,
  p_procedure_id text DEFAULT NULL, p_procedure_version integer DEFAULT NULL,
  p_reason_code text DEFAULT NULL
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_id bigint;
BEGIN
  INSERT INTO og_core.decision_correction
    (decision_id, session_uuid, principal_id, registration_ref, role_code, auth_xact, verdict,
     procedure_id, procedure_version, reason_code, after_action, corrected_at)
  VALUES
    -- Session, attribution, auth binding, chain and timing are all
    -- overwritten by the guard trigger from authoritative sources.
    (p_decision_id, '00000000-0000-0000-0000-000000000000', og_core.current_principal(), '-', '-', '0', p_verdict,
     p_procedure_id, p_procedure_version, p_reason_code, false, clock_timestamp())
  RETURNING correction_id INTO v_id;
  RETURN v_id;
END
$$;

-- ---------------------------------------------------------------------------
-- Actions follow the effective decision. Same as 007 except where marked.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION og_core.guard_action() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_d   og_core.hitl_decision;
  v_eff record;
BEGIN
  IF NEW.decision_id IS NULL THEN
    RETURN NEW;  -- the NOT NULL constraint rejects it
  END IF;
  SELECT * INTO v_d FROM og_core.hitl_decision WHERE decision_id = NEW.decision_id;
  IF NOT FOUND THEN
    RETURN NEW;  -- the foreign key rejects it
  END IF;
  -- 013: serialise with corrections, then read the decision in force.
  PERFORM 1 FROM og_core.hitl_decision WHERE decision_id = NEW.decision_id FOR UPDATE;
  SELECT * INTO v_eff FROM og_core.effective_decision(NEW.decision_id);
  IF v_eff.verdict NOT IN ('ACCEPT', 'OVERRIDE') THEN
    RAISE EXCEPTION USING ERRCODE = 'OG031',
      MESSAGE = format('decision %s is %s%s; only ACCEPT or OVERRIDE can be actioned', v_d.decision_id, v_eff.verdict,
                       CASE WHEN v_eff.correction_id IS NOT NULL THEN ' (after correction)' ELSE '' END);
  END IF;
  IF og_core.is_stopped(v_d.session_uuid) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG011', MESSAGE = 'session is hard-stopped';
  END IF;
  NEW.session_uuid      := v_d.session_uuid;
  NEW.procedure_id      := v_eff.procedure_id;
  NEW.procedure_version := v_eff.procedure_version;
  SELECT p.required_resource_class INTO NEW.required_resource_class
    FROM og_core.approved_procedure p
   WHERE p.procedure_id = v_eff.procedure_id AND p.version = v_eff.procedure_version;
  NEW.committed_at := clock_timestamp();
  RETURN NEW;
END
$$;

-- ---------------------------------------------------------------------------
-- KPI: corrections, from the ledger alone.
-- ---------------------------------------------------------------------------
CREATE VIEW og_kpi.decision_corrections AS
SELECT e.session_uuid,
       e.ts AS corrected_at,
       (e.payload ->> 'correction_of')::bigint AS decision_id,
       e.payload ->> 'verdict' AS verdict,
       (e.payload ->> 'after_action')::boolean AS after_action
  FROM og_kpi.ledger_event e
 WHERE e.event_type = 'HITL_DECISION' AND e.payload ? 'correction_of';

CREATE OR REPLACE VIEW og_kpi.kpi_summary AS
SELECT 'KPI-01 Door-to-Decision (median min)'::text AS metric, '< 15'::text AS target,
       (SELECT round(percentile_cont(0.5) WITHIN GROUP (ORDER BY minutes)::numeric, 2) FROM og_kpi.kpi01_door_to_decision) AS value
UNION ALL
SELECT 'KPI-02 Door-to-Resource (median min)', '< 30',
       (SELECT round(percentile_cont(0.5) WITHIN GROUP (ORDER BY minutes)::numeric, 2) FROM og_kpi.kpi02_door_to_resource)
UNION ALL
SELECT 'KPI-03 Procedure Match Acceptance', '> 0.90', (SELECT acceptance_rate FROM og_kpi.kpi03_procedure_acceptance)
UNION ALL
SELECT 'KPI-03 counter: override rate', 'watch', (SELECT override_rate FROM og_kpi.kpi03_procedure_acceptance)
UNION ALL
SELECT 'KPI-03 counter: proposal rate', 'watch', (SELECT proposal_rate FROM og_kpi.kpi03_procedure_acceptance)
UNION ALL
SELECT 'KPI-04 Turnaround (median min)', '< 10',
       (SELECT round(percentile_cont(0.5) WITHIN GROUP (ORDER BY minutes)::numeric, 2) FROM og_kpi.kpi04_turnaround)
UNION ALL
SELECT 'KPI-04 counter: re-opens', 'watch', (SELECT count(*)::numeric FROM og_kpi.kpi04_reopens)
UNION ALL
SELECT 'KPI-05 integrity: PASS with a fired rule', '0', (SELECT pass_with_fired_rule::numeric FROM og_kpi.kpi05_firewall_integrity)
UNION ALL
SELECT 'KPI-05 integrity: inference after STOP', '0', (SELECT inference_after_stop::numeric FROM og_kpi.kpi05_firewall_integrity)
UNION ALL
SELECT 'KPI-03 counter: sign-off corrections', 'watch', (SELECT count(*)::numeric FROM og_kpi.decision_corrections);
