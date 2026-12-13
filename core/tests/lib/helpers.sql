-- Test harness. Installed into the test template database only; never part of the Core.
--
-- Assertions emit   NOTICE: PASS  <label>   on success and raise   FAIL  <label>
-- on failure. tests/run.sh counts the PASS lines and stops a file at its first FAIL.
--
-- expect_error() asserts a specific SQLSTATE. Custom OGnnn codes (see
-- migrations/001_foundation.sql) let each test prove that the *intended* guard
-- fired, rather than any error at all.

CREATE SCHEMA og_test;
GRANT USAGE ON SCHEMA og_test TO PUBLIC;

CREATE FUNCTION og_test.pass(p_label text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  RAISE NOTICE 'PASS  %', p_label;
END $$;

CREATE FUNCTION og_test.ok(p_cond boolean, p_label text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  IF p_cond IS TRUE THEN
    RAISE NOTICE 'PASS  %', p_label;
  ELSE
    RAISE EXCEPTION 'FAIL  % (condition was %)', p_label, coalesce(p_cond::text, 'NULL');
  END IF;
END $$;

CREATE FUNCTION og_test.eq(p_actual anyelement, p_expected anyelement, p_label text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  IF p_actual IS NOT DISTINCT FROM p_expected THEN
    RAISE NOTICE 'PASS  %', p_label;
  ELSE
    RAISE EXCEPTION 'FAIL  % (expected %, got %)', p_label, p_expected, p_actual;
  END IF;
END $$;

-- Runs p_sql as the current role in a subtransaction. The failed attempt
-- leaves no trace; the assertion is on the SQLSTATE.
CREATE FUNCTION og_test.expect_error(p_sql text, p_sqlstate text, p_label text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  BEGIN
    EXECUTE p_sql;
  EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE = p_sqlstate THEN
      RAISE NOTICE 'PASS  %', p_label;
      RETURN;
    END IF;
    RAISE EXCEPTION 'FAIL  % (expected SQLSTATE %, got %: %)', p_label, p_sqlstate, SQLSTATE, SQLERRM;
  END;
  RAISE EXCEPTION 'FAIL  % (expected SQLSTATE %, but the statement succeeded)', p_label, p_sqlstate;
END $$;

CREATE FUNCTION og_test.expect_ok(p_sql text, p_label text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE p_sql;
  RAISE NOTICE 'PASS  %', p_label;
EXCEPTION WHEN OTHERS THEN
  RAISE EXCEPTION 'FAIL  % (unexpected %: %)', p_label, SQLSTATE, SQLERRM;
END $$;

GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA og_test TO PUBLIC;

-- ---------------------------------------------------------------------------
-- Pipeline drivers. These call the Core's own entry points as the test
-- superuser, so they exercise the same triggers as production paths.
-- Anything that authenticates must be its own top-level statement: one
-- authentication per transaction is itself a guardrail.
-- ---------------------------------------------------------------------------
CREATE FUNCTION og_test.clear_intake() RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT '{"age_band":"AGE_18_64","category":"CAT_1","measure_x":3,"flag_alpha":false,"flag_beta":false}'::jsonb
$$;

CREATE FUNCTION og_test.synthetic_identifiers() RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT '{"name":"Synthetic Testperson","nhs_number":"9990000001","date_of_birth":"1970-01-01","postcode":"ZZ99 9ZZ"}'::jsonb
$$;

CREATE FUNCTION og_test.arrive(p_intake jsonb DEFAULT og_test.clear_intake()) RETURNS uuid LANGUAGE sql AS $$
  SELECT og_core.register_arrival(og_test.synthetic_identifiers(), p_intake)
$$;

CREATE FUNCTION og_test.infer(p_session uuid, p_procedure text DEFAULT 'PROC_A', p_version integer DEFAULT 1,
                              p_injection boolean DEFAULT false) RETURNS bigint LANGUAGE sql AS $$
  SELECT og_guidance.record_inference(p_session, 'test-model', '1.0.0', 'tmpl-1',
           repeat('a', 64), p_procedure, p_version, 0.92, 'synthetic rationale', repeat('b', 64), 140, p_injection)
$$;

-- A cleared session with a recorded candidate, awaiting sign-off.
CREATE FUNCTION og_test.ready_for_signoff(p_procedure text DEFAULT 'PROC_A', p_injection boolean DEFAULT false)
RETURNS TABLE (session_uuid uuid, inference_id bigint) LANGUAGE plpgsql AS $$
DECLARE
  v_s uuid;
BEGIN
  v_s := og_test.arrive();
  IF og_core.run_firewall(v_s) <> 'PASS' THEN
    RAISE EXCEPTION 'test setup: clear intake did not pass the firewall';
  END IF;
  session_uuid := v_s;
  inference_id := og_test.infer(v_s, p_procedure, 1, p_injection);
  RETURN NEXT;
END $$;

-- Arrival -> firewall -> inference -> clinician ACCEPT -> committed action.
CREATE FUNCTION og_test.signed_action(p_procedure text DEFAULT 'PROC_A', p_signer text DEFAULT 'clin_1')
RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
  r record;
  v_decision bigint;
BEGIN
  SELECT * INTO r FROM og_test.ready_for_signoff(p_procedure);
  IF NOT og_core.authenticate(p_signer, 'TEST_SMARTCARD') THEN
    RAISE EXCEPTION 'test setup: authentication of % failed', p_signer;
  END IF;
  v_decision := og_core.record_decision(r.session_uuid, r.inference_id, 'ACCEPT');
  RETURN og_core.commit_action(v_decision);
END $$;

-- Authenticate and transition in one transaction (marking READY needs a person).
CREATE FUNCTION og_test.confirm_ready(p_resource text, p_principal text DEFAULT 'nurse_1')
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  PERFORM og_core.authenticate(p_principal, 'TEST_SMARTCARD');
  PERFORM og_core.transition_resource(p_resource, 'READY');
END $$;

GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA og_test TO PUBLIC;
