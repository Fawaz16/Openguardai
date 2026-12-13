-- GRD-03 PII stripping and Session_UUID pseudonymisation.
-- No direct identifier crosses into the guidance plane. Boundary violation is a
-- privilege error, not a code-review finding.
\ir ../fixtures/synthetic_pack.sql

SELECT og_test.arrive() AS s \gset
SELECT og_core.run_firewall(:'s');

-- Session_UUID: random v4, never derived from an identifier.
SELECT og_test.ok(substr(:'s', 15, 1) = '4' AND substr(:'s', 20, 1) IN ('8', '9', 'a', 'b'),
                  'Session_UUID is an RFC 4122 version-4 (random) UUID');
SELECT og_test.ok(
  (SELECT count(DISTINCT og_test.arrive()) = 5 FROM generate_series(1, 5)),
  'identical identifiers yield unrelated Session_UUIDs: not derivable, not correlatable');

-- The guidance plane's view of the world.
SET ROLE openguard_guidance;
SELECT og_test.expect_error($$SELECT * FROM og_ident.subject_identity$$, '42501', 'guidance cannot read identifiers');
SELECT og_test.expect_error($$SELECT * FROM og_core.intake_value$$,      '42501', 'guidance cannot read the raw intake record');
SELECT og_test.expect_error($$SELECT * FROM og_core.session$$,           '42501', 'guidance cannot read Core tables');
SELECT og_test.expect_error($$SELECT * FROM og_audit.ledger$$,           '42501', 'guidance cannot read the ledger');
SELECT og_test.expect_error($$SELECT og_ident.reidentify(gen_random_uuid(), 'INCIDENT_REVIEW')$$, '42501', 'guidance cannot attempt re-identification');
SELECT og_test.expect_error($$SELECT og_core.register_arrival('{}', '{}')$$, '42501', 'guidance cannot register arrivals');
SELECT og_test.ok(
  (SELECT array_agg(k ORDER BY k) FROM og_guidance.session_projection p, jsonb_object_keys(p.attributes) k
    WHERE p.session_uuid = :'s')
  = ARRAY['age_band', 'category', 'measure_x'],
  'the projection carries only attributes governance marked as projected');
RESET ROLE;

-- Intake is typed. There is no free-text field to carry an identifier.
SELECT og_test.expect_error($$SELECT og_core.register_arrival('{}', '{"name":"Synthetic Testperson"}')$$,
  'OG050', 'an undeclared attribute (e.g. a name) cannot enter the intake record');
SELECT og_test.expect_error($$SELECT og_core.register_arrival('{}', '{"measure_x":"9990000001"}')$$,
  'OG050', 'a string cannot be stored in an integer attribute');
SELECT og_test.expect_error($$SELECT og_core.register_arrival('{}', '{"category":"NHS 999 000 0001"}')$$,
  'OG050', 'an enum attribute accepts only its declared values');
SELECT og_test.expect_error($$SELECT og_core.register_arrival('{}', '{"measure_x":11}')$$,
  'OG050', 'an out-of-range value is rejected');
SELECT og_test.expect_error($$SELECT og_core.register_arrival('{}', '{"measure_x":3.5}')$$,
  'OG050', 'a fractional value is rejected for an integer attribute');
SELECT og_test.expect_error($$SELECT og_core.register_arrival('{}', '{"flag_alpha":"yes"}')$$,
  'OG050', 'a boolean attribute accepts only true or false');
SET ROLE openguard_governance;
SELECT og_test.expect_error($$INSERT INTO og_core.intake_attribute (attribute, value_type) VALUES ('notes', 'TEXT')$$,
  '23514', 'the intake schema has no TEXT type: free text cannot be declared');
SELECT og_test.expect_error($$INSERT INTO og_core.intake_attribute (attribute, value_type, enum_values) VALUES ('reason', 'ENUM', '{"free text here"}')$$,
  '23514', 'enum values are codes, not prose');
RESET ROLE;

-- The ledger is a complete decision record that holds no identifiers.
SELECT og_test.signed_action();
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM og_audit.ledger
               WHERE payload_canonical ~ '(9990000001|Synthetic Testperson|1970-01-01|ZZ99 9ZZ)'
                  OR actor_id ~ '(9990000001|Synthetic Testperson)'),
  'no identifier appears anywhere in the ledger');

-- Re-identification: separately authorised, every attempt audited.
SET ROLE openguard_app;
SELECT og_test.expect_error(format($$SELECT og_ident.reidentify(%L, 'INCIDENT_REVIEW')$$, :'s'), '42501', 'the control plane cannot re-identify');
SELECT og_test.expect_error($$SELECT * FROM og_ident.subject_identity$$, '42501', 'the control plane cannot read identifiers');
RESET ROLE;

SELECT set_config('og_test.s', :'s', false);

SET ROLE openguard_reidentifier;
SELECT og_test.ok(og_ident.reidentify(:'s', 'INCIDENT_REVIEW') IS NULL, 'unauthenticated re-identification returns nothing');
DO $$
BEGIN
  PERFORM og_core.authenticate('nurse_1', 'TEST_SMARTCARD');
  PERFORM og_test.ok(og_ident.reidentify(current_setting('og_test.s')::uuid, 'INCIDENT_REVIEW') IS NULL,
                     're-identification without REIDENTIFY authority returns nothing');
END $$;
DO $$
BEGIN
  PERFORM og_core.authenticate('ig_officer', 'TEST_SMARTCARD');
  PERFORM og_test.ok(og_ident.reidentify(current_setting('og_test.s')::uuid, 'free text: because I want to') IS NULL,
                     're-identification needs a coded purpose, not free text');
END $$;
DO $$
BEGIN
  PERFORM og_core.authenticate('ig_officer', 'TEST_SMARTCARD');
  PERFORM og_test.ok(og_ident.reidentify(current_setting('og_test.s')::uuid, 'INCIDENT_REVIEW') ->> 'nhs_number' = '9990000001',
                     'an authorised, authenticated principal with a coded purpose can re-identify');
END $$;
RESET ROLE;

SELECT og_test.ok(
  (SELECT array_agg(payload_canonical::jsonb ->> 'outcome' ORDER BY event_sequence)
     FROM og_audit.ledger
    WHERE event_type = 'AUTH_EVENT' AND payload_canonical LIKE '%REIDENTIFICATION_JOIN%')
  = ARRAY['DENIED_UNAUTHENTICATED', 'DENIED_NO_AUTHORITY', 'DENIED_INVALID_PURPOSE', 'GRANTED'],
  'every re-identification attempt, granted or denied, writes an AUTH_EVENT');
SELECT og_test.ok(
  (SELECT bool_and(session_uuid = :'s') FROM og_audit.ledger
    WHERE event_type = 'AUTH_EVENT' AND payload_canonical LIKE '%REIDENTIFICATION_JOIN%'),
  're-identification events name the session, not the person');
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM og_audit.ledger WHERE payload_canonical LIKE '%because I want%'),
  'free text from a rejected purpose never reaches the ledger');

-- Authentication cannot be forged by setting a variable, and is one principal per transaction.
DO $$
BEGIN
  PERFORM set_config('og.auth_principal', 'clin_1', true);
  PERFORM og_test.ok(og_core.current_principal() IS NULL, 'setting a configuration variable does not authenticate anyone');
  PERFORM og_test.ok(og_core.authenticate('clin_1', 'TEST_SMARTCARD'), 'authentication succeeds once');
  PERFORM og_test.ok(NOT og_core.authenticate('clin_2', 'TEST_SMARTCARD'), 'a second principal in the same transaction is denied');
  PERFORM og_test.eq(og_core.current_principal(), 'clin_1', 'the transaction stays bound to its first principal');
END $$;
DO $$
BEGIN
  PERFORM og_test.ok(og_core.current_principal() IS NULL, 'authentication does not outlive its transaction');
  PERFORM og_test.ok(NOT og_core.authenticate('nobody', 'TEST_SMARTCARD'), 'an unknown principal is denied');
END $$;
SELECT og_test.ok(
  (SELECT count(*) = 2 FROM og_audit.ledger
    WHERE event_type = 'AUTH_EVENT' AND payload_canonical LIKE '%"outcome":"DENIED"%'),
  'denied authentications are logged, not silently dropped');
