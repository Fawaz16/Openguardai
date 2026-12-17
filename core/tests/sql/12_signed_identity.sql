-- 012 Signed identity: the database verifies the token, so the application
-- relays identity but cannot mint it (closes Core limit 1).
\ir ../fixtures/synthetic_pack.sql

-- Primitives -----------------------------------------------------------------
-- RFC 4231 test cases 2 and 6 (the second exercises the hash-the-long-key path).
SELECT og_test.eq(encode(og_core.hmac_sha256(convert_to('Jefe', 'UTF8'),
                                             convert_to('what do ya want for nothing?', 'UTF8')), 'hex'),
  '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843', 'HMAC-SHA256 matches RFC 4231 test case 2');
SELECT og_test.eq(encode(og_core.hmac_sha256(decode(repeat('aa', 131), 'hex'),
                                             convert_to('Test Using Larger Than Block-Size Key - Hash Key First', 'UTF8')), 'hex'),
  '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54', 'HMAC-SHA256 matches RFC 4231 test case 6 (key longer than a block)');
SELECT og_test.eq(og_core.b64url_decode(og_core.b64url_encode(decode(repeat('fbff', 50), 'hex'))),
  decode(repeat('fbff', 50), 'hex'), 'base64url round-trips without padding or line breaks');

-- Token helpers (test-only) --------------------------------------------------
CREATE FUNCTION pg_temp.claims(p_sub text, p_iat_offset integer DEFAULT 0, p_lifetime integer DEFAULT 120,
                               p_aud text DEFAULT 'openguard', p_jti text DEFAULT NULL) RETURNS jsonb LANGUAGE sql AS $$
  SELECT jsonb_build_object('sub', p_sub, 'mth', 'TEST_SMARTCARD', 'aud', p_aud,
           'iat', floor(extract(epoch FROM clock_timestamp())) + p_iat_offset,
           'exp', floor(extract(epoch FROM clock_timestamp())) + p_iat_offset + p_lifetime,
           'jti', coalesce(p_jti, replace(gen_random_uuid()::text, '-', '')))
$$;
CREATE FUNCTION pg_temp.mint_raw(p_kid text, p_secret bytea, p_claims_text text) RETURNS text LANGUAGE sql AS $$
  SELECT h || '.' || og_core.b64url_encode(og_core.hmac_sha256(p_secret, convert_to(h, 'UTF8')))
    FROM (SELECT 'v1.' || p_kid || '.' || og_core.b64url_encode(convert_to(p_claims_text, 'UTF8')) AS h) x
$$;
CREATE FUNCTION pg_temp.mint(p_claims jsonb, p_kid text DEFAULT 'k1',
                             p_secret bytea DEFAULT decode(repeat('ab', 32), 'hex')) RETURNS text LANGUAGE sql AS $$
  SELECT pg_temp.mint_raw(p_kid, p_secret, p_claims::text)
$$;
CREATE FUNCTION pg_temp.last_auth() RETURNS jsonb LANGUAGE sql AS $$
  SELECT payload_canonical::jsonb FROM og_audit.ledger WHERE event_type = 'AUTH_EVENT'
   ORDER BY event_sequence DESC LIMIT 1
$$;
CREATE FUNCTION pg_temp.denied_for(p_token text, p_reason text) RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
  RETURN NOT og_core.authenticate_token(p_token)
     AND pg_temp.last_auth() ->> 'outcome' = 'DENIED'
     AND pg_temp.last_auth() ->> 'reason' = p_reason;
END $$;

-- SIGNED mode is refused while no key could ever satisfy it.
SELECT og_test.expect_error($$SELECT og_core.authenticate('gov_lead', 'TEST_SMARTCARD'), og_core.require_signed_identity()$$,
  'OG071', 'SIGNED mode cannot be switched on before an identity key exists (it would lock everyone out)');

-- Keys -----------------------------------------------------------------------
SELECT og_test.expect_error($$SELECT og_core.register_idp_key('kshort', decode('abcd', 'hex'))$$,
  '23514', 'an identity key shorter than 32 bytes is refused');
SELECT og_core.register_idp_key('k1', decode(repeat('ab', 32), 'hex'));
SELECT og_core.register_idp_key('k2', decode(repeat('cd', 32), 'hex'));
SELECT og_test.ok(
  (SELECT payload_canonical::jsonb #>> '{row,fingerprint_sha256}' = encode(sha256(decode(repeat('ab', 32), 'hex')), 'hex')
          AND payload_canonical NOT LIKE '%' || repeat('ab', 32) || '%'
     FROM og_audit.ledger WHERE payload_canonical LIKE '%og_core.idp_key%' ORDER BY event_sequence LIMIT 1),
  'key registration is ledgered by fingerprint; the secret never enters the ledger');
SELECT og_test.expect_error($$UPDATE og_core.idp_key SET secret = decode(repeat('00', 32), 'hex') WHERE key_id = 'k1'$$,
  'OG071', 'a key secret is immutable');
SELECT og_test.expect_error($$DELETE FROM og_core.idp_key WHERE key_id = 'k1'$$, 'OG001', 'a key is never deleted');
SELECT og_test.expect_error($$TRUNCATE og_core.idp_key CASCADE$$, 'OG001', 'the key table cannot be truncated');

-- Privilege: no application role can read a secret or register a key.
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM unnest(ARRAY['openguard_app', 'openguard_guidance', 'openguard_governance',
                                         'openguard_verifier', 'openguard_reidentifier']) r
               WHERE has_table_privilege(r, 'og_core.idp_key', 'SELECT')
                  OR has_function_privilege(r, 'og_core.register_idp_key(text, bytea)', 'EXECUTE')),
  'no role can read identity-key secrets or register a key: a compromised application cannot forge a token');
SET ROLE openguard_app;
SELECT og_test.expect_error($$SELECT secret FROM og_core.idp_key$$, '42501', '...asserted by trying, as the application role');
SELECT og_test.expect_error($$SELECT og_core.register_idp_key('evil', decode(repeat('ee', 32), 'hex'))$$, '42501',
  '...and the application role cannot plant its own key');
RESET ROLE;

-- A valid token --------------------------------------------------------------
SELECT pg_temp.mint(pg_temp.claims('clin_1')) AS tok \gset
SELECT * FROM og_test.ready_for_signoff() \gset
SET ROLE openguard_app;
SELECT og_core.authenticate_token(:'tok') AS granted,
       og_core.record_decision(:'session_uuid', :inference_id, 'ACCEPT') AS decision_id \gset
RESET ROLE;
SELECT og_test.ok(:'granted'::boolean, 'a valid signed token authenticates, through the application role');
SELECT og_test.ok(
  (SELECT d.principal_id = 'clin_1' AND a.token_jti IS NOT NULL
     FROM og_core.hitl_decision d JOIN og_core.auth_assertion a ON a.xact_id = d.auth_xact
    WHERE d.decision_id = :decision_id),
  '...and the sign-off it carries is bound to the verified token');
SELECT og_test.ok(
  (SELECT payload_canonical::jsonb @> '{"outcome":"GRANTED","identity":"SIGNED","key_id":"k1","principal_id":"clin_1"}'
     FROM og_audit.ledger WHERE event_type = 'AUTH_EVENT' AND payload_canonical LIKE '%"SIGNED"%'
    ORDER BY event_sequence DESC LIMIT 1),
  'the grant is ledgered as a SIGNED identity with its key id');

-- Denials --------------------------------------------------------------------
SELECT og_test.ok(pg_temp.denied_for(:'tok', 'REPLAYED'), 'a token cannot be used twice (replay refused)');
SELECT og_test.ok(pg_temp.denied_for(pg_temp.mint(pg_temp.claims('clin_1'), 'k1', decode(repeat('00', 32), 'hex')), 'BAD_SIGNATURE'),
  'a token signed with the wrong key is refused');
SELECT og_test.ok(
  pg_temp.denied_for(
    (SELECT p[1] || '.' || p[2] || '.' || og_core.b64url_encode(convert_to(pg_temp.claims('clin_2')::text, 'UTF8')) || '.' || p[4]
       FROM string_to_array(pg_temp.mint(pg_temp.claims('clin_1')), '.') p),
    'BAD_SIGNATURE'),
  'swapping the principal inside a signed token breaks the signature');
SELECT og_test.ok(pg_temp.denied_for(pg_temp.mint(pg_temp.claims('clin_1'), 'k9'), 'UNKNOWN_OR_RETIRED_KEY'),
  'a token naming an unregistered key is refused');
SELECT og_test.ok(pg_temp.denied_for(pg_temp.mint(pg_temp.claims('clin_1', -400, 120)), 'EXPIRED'), 'an expired token is refused');
SELECT og_test.ok(pg_temp.denied_for(pg_temp.mint(pg_temp.claims('clin_1', 0, 3600)), 'LIFETIME_NOT_PERMITTED'),
  'a token valid for longer than 300 seconds is refused');
SELECT og_test.ok(pg_temp.denied_for(pg_temp.mint(pg_temp.claims('clin_1', 600, 120)), 'NOT_YET_VALID'),
  'a token issued in the future is refused');
SELECT og_test.ok(pg_temp.denied_for(pg_temp.mint(pg_temp.claims('clin_1', 0, 120, 'other-service')), 'WRONG_AUDIENCE'),
  'a token issued for another audience is refused');
SELECT og_test.ok(pg_temp.denied_for(pg_temp.mint(pg_temp.claims('nobody_here')), 'UNKNOWN_PRINCIPAL'),
  'a signed token for an unknown principal is refused');
SELECT og_test.ok(pg_temp.denied_for(pg_temp.mint_raw('k1', decode(repeat('ab', 32), 'hex'), 'not json at all'), 'MALFORMED_CLAIMS'),
  'signed but unparseable claims are refused');
SELECT og_test.ok(pg_temp.denied_for(pg_temp.mint(pg_temp.claims('clin_1') - 'jti'), 'MALFORMED_CLAIMS'),
  'a token without a single-use jti is refused');
SELECT og_test.ok(pg_temp.denied_for(E'v1.k1.\u0007forged\nAUTH GRANTED', 'MALFORMED_TOKEN'), 'a malformed token is refused');
SELECT og_test.ok(
  (SELECT payload_canonical NOT LIKE '%forged%' AND payload_canonical::jsonb ? 'token_sha256' AND actor_id = 'UNKNOWN'
     FROM og_audit.ledger WHERE event_type = 'AUTH_EVENT' ORDER BY event_sequence DESC LIMIT 1),
  '...and is ledgered only as its SHA-256, attributed to no one');
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM og_audit.ledger WHERE event_type = 'AUTH_EVENT'
                 AND payload_canonical::jsonb ->> 'reason' = 'BAD_SIGNATURE'
                 AND payload_canonical::jsonb ? 'claimed_principal'),
  'claims of an unverified token are never recorded as if they were true');
DO $$
BEGIN
  PERFORM og_core.authenticate_token(pg_temp.mint(pg_temp.claims('clin_1')));
  PERFORM og_test.ok(pg_temp.denied_for(pg_temp.mint(pg_temp.claims('clin_2')), 'TRANSACTION_ALREADY_AUTHENTICATED'),
    'one authentication per transaction holds for tokens too');
END $$;

-- Retiring a key closes it.
SELECT og_test.expect_error($$SELECT og_core.retire_idp_key('k2')$$, 'OG070', 'retiring a key needs an authenticated governance approver');
SELECT og_core.authenticate('gov_lead', 'TEST_SMARTCARD'), og_core.retire_idp_key('k2');
SELECT og_test.ok(pg_temp.denied_for(pg_temp.mint(pg_temp.claims('clin_1'), 'k2', decode(repeat('cd', 32), 'hex')), 'UNKNOWN_OR_RETIRED_KEY'),
  'a token signed with a retired key is refused');

-- Identity mode ratchet ------------------------------------------------------
SELECT og_test.expect_error($$SELECT og_core.require_signed_identity()$$, 'OG070', 'switching to SIGNED needs an authenticated approver');
SELECT og_test.expect_error($$SELECT og_core.authenticate('clin_1', 'TEST_SMARTCARD'), og_core.require_signed_identity()$$,
  'OG060', '...holding GOVERNANCE_APPROVE');
SELECT og_core.authenticate('gov_lead', 'TEST_SMARTCARD'), og_core.require_signed_identity();
SELECT og_test.eq(og_core.identity_mode(), 'SIGNED', 'a governance approver can switch the Core to SIGNED identity');

SELECT og_test.ok(
  NOT og_core.authenticate('clin_1', 'TEST_SMARTCARD') AND pg_temp.last_auth() ->> 'reason' = 'SIGNED_IDENTITY_REQUIRED',
  'in SIGNED mode an asserted identity is refused and the refusal ledgered');
SELECT * FROM og_test.ready_for_signoff() \gset s2_
SELECT og_test.expect_error(format($$SELECT og_core.authenticate('clin_1', 'TEST_SMARTCARD'), og_core.record_decision(%L, %s, 'ACCEPT')$$,
                                   :'s2_session_uuid', :s2_inference_id),
  'OG070', '...so asserted identity can no longer satisfy a sign-off');
SELECT og_core.transition_resource('CHAIR-01', 'AWAITING_CLEAN');
SELECT og_test.expect_error($$SELECT og_core.authenticate('nurse_1', 'TEST_SMARTCARD'), og_core.transition_resource('CHAIR-01', 'READY')$$,
  'OG070', '...nor a physical READY confirmation');
SELECT og_test.ok(
  (SELECT og_core.authenticate('ig_officer', 'TEST_SMARTCARD') IS FALSE
          AND og_ident.reidentify(:'s2_session_uuid', 'DIRECT_CARE') IS NULL),
  '...nor re-identification');
SELECT og_test.ok(
  (SELECT og_core.authenticate_token(pg_temp.mint(pg_temp.claims('clin_1')))
          AND og_core.record_decision(:'s2_session_uuid', :s2_inference_id, 'ACCEPT') > 0),
  'a signed token still signs off in SIGNED mode');
SELECT og_test.expect_error($$UPDATE og_core.identity_policy SET mode = 'ASSERTED'$$, 'OG071',
  'SIGNED mode can never be switched back (enforcement only goes up), even by the owner');
SELECT og_test.expect_error($$DELETE FROM og_core.identity_policy$$, 'OG001', 'the identity policy cannot be deleted');
SELECT og_test.expect_error($$INSERT INTO og_core.identity_policy (singleton, mode) VALUES (true, 'ASSERTED')$$, 'OG071',
  'a second identity policy cannot be added');

SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_audit.verify_chain()), 'the ledger verifies clean');
