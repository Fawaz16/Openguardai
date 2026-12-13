-- 005 · Pre-AI deterministic red-flag firewall (GRD-02).
--
-- A pure, deterministic function of the stored intake record and the active
-- rule set. Every evaluation, pass or stop, is recorded and ledgered as
-- TRIAGE_RULE_EVALUATION, which makes KPI-05's denominator real.
--
-- Fail-closed in three ways:
--   * an attribute a rule needs is absent      -> the rule fires
--   * no ACTIVE rule set                        -> STOP (FIREWALL_UNAVAILABLE)
--   * any error during evaluation               -> STOP (FIREWALL_ERROR)
-- A STOP is terminal for the automated pathway. There is no override, no
-- bypass flag and no administrative route around it.

CREATE FUNCTION og_core.rule_fires(p_operator text, p_operand jsonb, p_value jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_operand_type text;
BEGIN
  -- A red flag that cannot be positively excluded is treated as present.
  IF p_value IS NULL OR jsonb_typeof(p_value) = 'null' THEN
    RETURN true;
  END IF;

  -- Type disagreement cannot be evaluated safely, so it fires.
  v_operand_type := CASE WHEN p_operator = 'IN' THEN jsonb_typeof(p_operand -> 0)
                         ELSE jsonb_typeof(p_operand) END;
  IF jsonb_typeof(p_value) IS DISTINCT FROM v_operand_type THEN
    RETURN true;
  END IF;

  CASE p_operator
    WHEN 'EQ'  THEN RETURN p_value = p_operand;
    WHEN 'NEQ' THEN RETURN p_value <> p_operand;
    WHEN 'IN'  THEN RETURN p_operand @> jsonb_build_array(p_value);
    WHEN 'GT'  THEN RETURN (p_value #>> '{}')::numeric >  (p_operand #>> '{}')::numeric;
    WHEN 'GTE' THEN RETURN (p_value #>> '{}')::numeric >= (p_operand #>> '{}')::numeric;
    WHEN 'LT'  THEN RETURN (p_value #>> '{}')::numeric <  (p_operand #>> '{}')::numeric;
    WHEN 'LTE' THEN RETURN (p_value #>> '{}')::numeric <= (p_operand #>> '{}')::numeric;
    ELSE RETURN true;
  END CASE;
END
$$;

CREATE TABLE og_core.firewall_evaluation (
  evaluation_id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  session_uuid     uuid  NOT NULL REFERENCES og_core.session,
  rule_set_id      text  REFERENCES og_core.rule_set,
  rule_set_hash    bytea,
  input_hash       text  NOT NULL CHECK (input_hash ~ '^[0-9a-f]{64}$'),
  verdict          text  NOT NULL CHECK (verdict IN ('PASS', 'STOP')),
  stop_reason      text  CHECK (stop_reason IN ('RED_FLAG', 'FIREWALL_UNAVAILABLE', 'FIREWALL_ERROR')),
  rule_verdicts    jsonb NOT NULL CHECK (jsonb_typeof(rule_verdicts) = 'object'),
  escalation_route text,
  evaluated_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK ((verdict = 'STOP') = (stop_reason IS NOT NULL)),
  CHECK (verdict = 'PASS' OR escalation_route IS NOT NULL),
  CHECK (verdict = 'STOP' OR (rule_set_id IS NOT NULL AND rule_set_hash IS NOT NULL))
);
CREATE INDEX firewall_evaluation_session_idx ON og_core.firewall_evaluation (session_uuid, evaluation_id);

-- A recorded PASS must be consistent with the active rule set: every rule of
-- that set present and CLEAR. A forged PASS written directly by any role is
-- not insertable.
CREATE FUNCTION og_core.guard_firewall_evaluation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_rs og_core.rule_set;
BEGIN
  IF EXISTS (SELECT 1 FROM og_core.firewall_evaluation f
              WHERE f.session_uuid = NEW.session_uuid AND f.verdict = 'STOP') THEN
    RAISE EXCEPTION USING ERRCODE = 'OG011',
      MESSAGE = format('session %s is hard-stopped; the automated pathway is terminal', NEW.session_uuid);
  END IF;

  NEW.evaluated_at := clock_timestamp();
  IF NEW.verdict = 'STOP' THEN
    RETURN NEW;
  END IF;

  SELECT * INTO v_rs FROM og_core.rule_set WHERE rule_set_id = NEW.rule_set_id;
  IF NOT FOUND OR v_rs.status <> 'ACTIVE' OR v_rs.content_hash IS DISTINCT FROM NEW.rule_set_hash THEN
    RAISE EXCEPTION USING ERRCODE = 'OG014',
      MESSAGE = 'a PASS must reference the ACTIVE rule set and its content hash';
  END IF;
  IF (SELECT array_agg(k ORDER BY k COLLATE "C") FROM jsonb_object_keys(NEW.rule_verdicts) k)
     IS DISTINCT FROM
     (SELECT array_agg(r.rule_id ORDER BY r.rule_id COLLATE "C") FROM og_core.rule r WHERE r.rule_set_id = NEW.rule_set_id)
     OR EXISTS (SELECT 1 FROM jsonb_each_text(NEW.rule_verdicts) e WHERE e.value <> 'CLEAR') THEN
    RAISE EXCEPTION USING ERRCODE = 'OG014',
      MESSAGE = 'a PASS requires a CLEAR verdict for every rule in the active rule set';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER firewall_evaluation_guard
  BEFORE INSERT ON og_core.firewall_evaluation
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_firewall_evaluation();
CREATE TRIGGER firewall_evaluation_append_only
  BEFORE UPDATE OR DELETE ON og_core.firewall_evaluation
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

CREATE FUNCTION og_core.ledger_firewall_evaluation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM og_audit.append_event('TRIAGE_RULE_EVALUATION', NEW.session_uuid, og_core.actor(),
    jsonb_build_object(
      'evaluation_id',     NEW.evaluation_id,
      'rule_set_id',       NEW.rule_set_id,
      'rule_set_hash',     encode(NEW.rule_set_hash, 'hex'),
      'input_hash',        NEW.input_hash,
      'rule_verdicts',     NEW.rule_verdicts,
      'terminal_verdict',  NEW.verdict,
      'stop_reason',       NEW.stop_reason,
      'escalation_route',  NEW.escalation_route));
  RETURN NULL;
END
$$;
CREATE TRIGGER firewall_evaluation_ledger
  AFTER INSERT ON og_core.firewall_evaluation
  FOR EACH ROW EXECUTE FUNCTION og_core.ledger_firewall_evaluation();

CREATE FUNCTION og_core.run_firewall(p_session uuid) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_rs        og_core.rule_set;
  v_input     jsonb;
  v_input_hash text;
  v_verdicts  jsonb := '{}';
  v_fired     integer := 0;
  v_route     text;
  v_verdict   text;
  v_reason    text;
  r           og_core.rule;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM og_core.session WHERE session_uuid = p_session) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG012', MESSAGE = format('unknown session %s', p_session);
  END IF;

  v_input      := og_core.intake_record(p_session);
  v_input_hash := og_core.sha256_hex(og_audit.canonical_json(v_input));

  SELECT * INTO v_rs FROM og_core.rule_set WHERE status = 'ACTIVE';
  IF NOT FOUND THEN
    v_verdict := 'STOP';
    v_reason  := 'FIREWALL_UNAVAILABLE';
    v_route   := 'STANDARD_HUMAN_ASSESSMENT';
  ELSE
    BEGIN
      FOR r IN SELECT * FROM og_core.rule WHERE rule_set_id = v_rs.rule_set_id ORDER BY rule_id COLLATE "C" LOOP
        IF og_core.rule_fires(r.operator, r.operand, v_input -> r.attribute) THEN
          v_verdicts := v_verdicts || jsonb_build_object(r.rule_id, 'FIRED');
          v_fired    := v_fired + 1;
          v_route    := coalesce(v_route, r.escalation_route);
        ELSE
          v_verdicts := v_verdicts || jsonb_build_object(r.rule_id, 'CLEAR');
        END IF;
      END LOOP;

      IF v_verdicts = '{}'::jsonb THEN
        RAISE EXCEPTION 'active rule set has no rules';
      END IF;
      v_verdict := CASE WHEN v_fired > 0 THEN 'STOP' ELSE 'PASS' END;
      v_reason  := CASE WHEN v_fired > 0 THEN 'RED_FLAG' END;
    EXCEPTION WHEN OTHERS THEN
      v_verdict  := 'STOP';
      v_reason   := 'FIREWALL_ERROR';
      v_route    := 'STANDARD_HUMAN_ASSESSMENT';
      v_verdicts := jsonb_build_object('_error', SQLSTATE);
    END;
  END IF;

  INSERT INTO og_core.firewall_evaluation
    (session_uuid, rule_set_id, rule_set_hash, input_hash, verdict, stop_reason, rule_verdicts, escalation_route)
  VALUES
    (p_session, v_rs.rule_set_id, v_rs.content_hash, v_input_hash, v_verdict, v_reason, v_verdicts, v_route);

  RETURN v_verdict;
END
$$;

-- A session is cleared for the guidance plane when it has a PASS and has never stopped.
CREATE FUNCTION og_core.latest_pass(p_session uuid) RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT CASE WHEN EXISTS (SELECT 1 FROM og_core.firewall_evaluation f
                            WHERE f.session_uuid = p_session AND f.verdict = 'STOP')
              THEN NULL
              ELSE (SELECT max(f.evaluation_id) FROM og_core.firewall_evaluation f
                     WHERE f.session_uuid = p_session AND f.verdict = 'PASS')
         END
$$;

CREATE FUNCTION og_core.is_stopped(p_session uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT EXISTS (SELECT 1 FROM og_core.firewall_evaluation f
                  WHERE f.session_uuid = p_session AND f.verdict = 'STOP')
$$;
