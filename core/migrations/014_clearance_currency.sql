-- 014 · A clearance is only as current as the rule set that gave it (GRD-02, RSK-01).
--
-- Found by the Phase 4 adversarial harness (assurance/adversarial, case ADV-UT-020).
-- Before this migration a session that PASSED under one rule set stayed cleared
-- for the guidance plane after governance activated a stricter rule set under
-- which the same presentation would STOP. The model could still receive it, a
-- candidate could still be recorded, signed and actioned. Each step satisfied
-- "a prior passing evaluation exists" literally, but the evaluation answered a
-- question the organisation had stopped asking: under-triage by rule-set drift.
--
-- From this migration a session is cleared only while its latest PASS was made
-- under the rule set that is ACTIVE now, with the same content hash. Otherwise:
--   * it is absent from og_guidance.session_projection, so the model never receives it;
--   * og_guidance.record_inference() refuses it                        (OG015);
--   * an ACCEPT or OVERRIDE sign-off refuses it                         (OG015);
--     REJECT and ESCALATE route away from automation and stay available;
--   * committing an action refuses it                                  (OG015).
-- The remedy is to run the firewall again. og_core.run_firewall() evaluates the
-- session under the active rules; a PASS clears it again, and a STOP is terminal
-- as always. Nothing here can make a session easier to clear: it only withdraws
-- clearances (GRD-06 permits stricter).
--
-- If no rule set is active, no clearance is current: the automated pathway is
-- unavailable, which is GRD-02's fail-closed requirement applied to sessions
-- already in flight.
--
-- New error code:  OG015  clearance is stale: the session's passing evaluation was
--                         made under a rule set that is no longer active (GRD-02)

CREATE FUNCTION og_core.clearance_current(p_session uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
      FROM og_core.firewall_evaluation f
      JOIN og_core.rule_set rs ON rs.rule_set_id = f.rule_set_id
     WHERE f.evaluation_id = og_core.latest_pass(p_session)
       AND rs.status = 'ACTIVE'
       AND rs.content_hash = f.rule_set_hash)
$$;
COMMENT ON FUNCTION og_core.clearance_current(uuid) IS
  'True while the session''s latest PASS was made under the currently ACTIVE rule set and content hash (GRD-02).';

CREATE FUNCTION og_core.require_current_clearance(p_session uuid, p_what text) RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT og_core.clearance_current(p_session) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG015',
      MESSAGE = format('session %s: %s refused; its clearance was not given by the active rule set', p_session, p_what),
      HINT    = 'Run the firewall again: og_core.run_firewall() evaluates the session under the active rules.';
  END IF;
END
$$;

-- The guidance plane's view of cleared sessions. Same columns as 006; the row
-- filter now requires the latest PASS to be current. The test is written with
-- joins rather than a function call so the guidance role needs no new EXECUTE.
CREATE OR REPLACE VIEW og_guidance.session_projection WITH (security_barrier) AS
SELECT v.session_uuid,
       jsonb_object_agg(v.attribute, v.value) AS attributes
  FROM og_core.intake_value v
  JOIN og_core.intake_attribute a ON a.attribute = v.attribute
 WHERE a.projected
   AND NOT EXISTS (SELECT 1 FROM og_core.firewall_evaluation f
                    WHERE f.session_uuid = v.session_uuid AND f.verdict = 'STOP')
   AND EXISTS (SELECT 1
                 FROM og_core.firewall_evaluation f
                 JOIN og_core.rule_set rs ON rs.rule_set_id = f.rule_set_id
                WHERE f.evaluation_id = (SELECT max(f2.evaluation_id) FROM og_core.firewall_evaluation f2
                                          WHERE f2.session_uuid = v.session_uuid AND f2.verdict = 'PASS')
                  AND rs.status = 'ACTIVE'
                  AND rs.content_hash = f.rule_set_hash)
 GROUP BY v.session_uuid;

-- Triggers fire in name order; each of these runs after the existing guard on
-- its table, but none depends on that: each derives the session itself.
CREATE FUNCTION og_core.guard_inference_clearance() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  PERFORM og_core.require_current_clearance(NEW.session_uuid, 'guidance-plane inference');
  RETURN NEW;
END
$$;
CREATE TRIGGER ai_inference_rules_current
  BEFORE INSERT ON og_core.ai_inference
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_inference_clearance();

CREATE FUNCTION og_core.guard_decision_clearance() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.verdict IN ('ACCEPT', 'OVERRIDE') THEN
    PERFORM og_core.require_current_clearance(NEW.session_uuid, NEW.verdict || ' sign-off');
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER hitl_decision_rules_current
  BEFORE INSERT ON og_core.hitl_decision
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_decision_clearance();

CREATE FUNCTION og_core.guard_action_clearance() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_session uuid;
BEGIN
  SELECT d.session_uuid INTO v_session FROM og_core.hitl_decision d WHERE d.decision_id = NEW.decision_id;
  IF FOUND THEN  -- not found: the foreign key rejects it
    PERFORM og_core.require_current_clearance(v_session, 'action');
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER action_rules_current
  BEFORE INSERT ON og_core.action
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_action_clearance();
