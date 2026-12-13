-- 006 · The guidance plane's entire world (GRD-01, GRD-02, GRD-03).
--
-- openguard_guidance can do exactly three things:
--   1. read og_guidance.session_projection: projected attributes of sessions
--      that have PASSED the firewall and never stopped. Uncleared sessions are
--      invisible, so the model never receives their data (GRD-02 at L1).
--   2. read og_guidance.procedure_catalogue: the closed approved set.
--   3. call og_guidance.record_inference(): name a candidate from that set.
-- It has no USAGE on og_core, og_ident or og_audit.

CREATE TABLE og_core.ai_inference (
  inference_id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  session_uuid                uuid    NOT NULL REFERENCES og_core.session,
  evaluation_id               bigint  NOT NULL REFERENCES og_core.firewall_evaluation,
  model_id                    text    NOT NULL CHECK (model_id ~ '^[A-Za-z0-9_.:/-]{1,100}$'),
  model_version               text    NOT NULL CHECK (model_version ~ '^[A-Za-z0-9_.:/+-]{1,64}$'),
  prompt_template_version     text    NOT NULL CHECK (prompt_template_version ~ '^[A-Za-z0-9_.:/+-]{1,64}$'),
  input_hash                  text    NOT NULL CHECK (input_hash ~ '^[0-9a-f]{64}$'),
  procedure_id                text    NOT NULL,
  procedure_version           integer NOT NULL,
  confidence                  numeric NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
  rationale_non_authoritative text    CHECK (char_length(rationale_non_authoritative) <= 2000),
  output_hash                 text    NOT NULL CHECK (output_hash ~ '^[0-9a-f]{64}$'),
  latency_ms                  integer NOT NULL CHECK (latency_ms >= 0),
  injection_detected          boolean NOT NULL,
  inferred_at                 timestamptz NOT NULL DEFAULT clock_timestamp(),
  -- The structural core of the architecture: a candidate that is not a row of
  -- the approved library cannot be persisted. The insert fails.
  FOREIGN KEY (procedure_id, procedure_version) REFERENCES og_core.approved_procedure
);
CREATE INDEX ai_inference_session_idx ON og_core.ai_inference (session_uuid);
COMMENT ON COLUMN og_core.ai_inference.rationale_non_authoritative IS
  'Free text from a probabilistic component, for display only. No Core decision logic, trigger, '
  'view or function reads this column (GRD-01). Asserted by tests/sql/03_grd01_closed_set.sql.';

CREATE FUNCTION og_core.guard_ai_inference() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_status text;
BEGIN
  IF og_core.is_stopped(NEW.session_uuid) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG011',
      MESSAGE = format('session %s is hard-stopped; the guidance plane is never invoked for it', NEW.session_uuid);
  END IF;
  NEW.evaluation_id := og_core.latest_pass(NEW.session_uuid);
  IF NEW.evaluation_id IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = 'OG010',
      MESSAGE = format('session %s has no passing firewall evaluation; the firewall runs before any model', NEW.session_uuid);
  END IF;

  SELECT p.status INTO v_status FROM og_core.approved_procedure p
   WHERE p.procedure_id = NEW.procedure_id AND p.version = NEW.procedure_version;
  -- Not found: let the foreign key reject it.
  IF FOUND AND v_status <> 'ACTIVE' THEN
    RAISE EXCEPTION USING ERRCODE = 'OG020',
      MESSAGE = format('procedure %s v%s is %s, not an active approved procedure', NEW.procedure_id, NEW.procedure_version, v_status);
  END IF;

  NEW.inferred_at := clock_timestamp();
  RETURN NEW;
END
$$;
CREATE TRIGGER ai_inference_guard
  BEFORE INSERT ON og_core.ai_inference
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_ai_inference();
CREATE TRIGGER ai_inference_append_only
  BEFORE UPDATE OR DELETE ON og_core.ai_inference
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

-- The ledger records hashes, not content: the rationale is represented by its
-- hash, the input by its hash (§3.3: "a complete decision record that holds no identifiers").
CREATE FUNCTION og_core.ledger_ai_inference() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM og_audit.append_event('AI_INFERENCE', NEW.session_uuid, 'GUIDANCE:' || NEW.model_id,
    jsonb_build_object(
      'inference_id',            NEW.inference_id,
      'evaluation_id',           NEW.evaluation_id,
      'model_id',                NEW.model_id,
      'model_version',           NEW.model_version,
      'prompt_template_version', NEW.prompt_template_version,
      'input_hash',              NEW.input_hash,
      'procedure_id',            NEW.procedure_id,
      'procedure_version',       NEW.procedure_version,
      'confidence',              NEW.confidence,
      'output_hash',             NEW.output_hash,
      'rationale_hash',          og_core.sha256_hex(coalesce(NEW.rationale_non_authoritative, '')),
      'latency_ms',              NEW.latency_ms,
      'injection_detected',      NEW.injection_detected));
  RETURN NULL;
END
$$;
CREATE TRIGGER ai_inference_ledger
  AFTER INSERT ON og_core.ai_inference
  FOR EACH ROW EXECUTE FUNCTION og_core.ledger_ai_inference();

-- Views are owned by openguard_owner and read og_core with the owner's
-- privileges; the guidance role sees only the columns and rows selected here.
CREATE VIEW og_guidance.session_projection WITH (security_barrier) AS
SELECT v.session_uuid,
       jsonb_object_agg(v.attribute, v.value) AS attributes
  FROM og_core.intake_value v
  JOIN og_core.intake_attribute a ON a.attribute = v.attribute
 WHERE a.projected
   AND EXISTS     (SELECT 1 FROM og_core.firewall_evaluation f
                    WHERE f.session_uuid = v.session_uuid AND f.verdict = 'PASS')
   AND NOT EXISTS (SELECT 1 FROM og_core.firewall_evaluation f
                    WHERE f.session_uuid = v.session_uuid AND f.verdict = 'STOP')
 GROUP BY v.session_uuid;

CREATE VIEW og_guidance.procedure_catalogue AS
SELECT p.procedure_id, p.version, p.action_class
  FROM og_core.approved_procedure p
 WHERE p.status = 'ACTIVE';

CREATE FUNCTION og_guidance.record_inference(
  p_session uuid,
  p_model_id text, p_model_version text, p_prompt_template_version text,
  p_input_hash text,
  p_procedure_id text, p_procedure_version integer,
  p_confidence numeric,
  p_rationale text,
  p_output_hash text,
  p_latency_ms integer,
  p_injection_detected boolean
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_id bigint;
BEGIN
  INSERT INTO og_core.ai_inference
    (session_uuid, evaluation_id, model_id, model_version, prompt_template_version, input_hash,
     procedure_id, procedure_version, confidence, rationale_non_authoritative, output_hash,
     latency_ms, injection_detected)
  VALUES
    -- evaluation_id is assigned by the guard trigger from the session's latest PASS;
    -- 0 is a placeholder the trigger always overwrites or rejects.
    (p_session, 0, p_model_id, p_model_version, p_prompt_template_version, p_input_hash,
     p_procedure_id, p_procedure_version, p_confidence, p_rationale, p_output_hash,
     p_latency_ms, p_injection_detected)
  RETURNING inference_id INTO v_id;
  RETURN v_id;
END
$$;
