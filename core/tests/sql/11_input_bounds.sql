-- Sentinel audit, area 4: input bounds on paths that reach the append-only ledger.
--
-- The ledger cannot be updated, deleted or truncated, so anything written to it
-- is written for ever. authenticate() is callable BEFORE anyone is authenticated
-- and logs every denial, so its arguments are attacker-controlled input to a
-- permanent store. They must be shape-checked and bounded, and a malformed value
-- must be recorded as evidence (a hash), never copied in verbatim.
\ir ../fixtures/synthetic_pack.sql

SET ROLE openguard_app;

-- A megabyte "principal id" is denied without being stored.
DO $$
BEGIN
  PERFORM og_test.ok(NOT og_core.authenticate(repeat('x', 1000000), 'TEST_SMARTCARD'),
                     'an oversized principal id is denied');
END $$;
RESET ROLE;
SELECT og_test.ok(
  (SELECT max(octet_length(payload_canonical)) < 2000 AND max(char_length(actor_id)) <= 64
     FROM og_audit.ledger WHERE event_type = 'AUTH_EVENT'),
  '...and neither the payload nor the actor column absorbs it');
SELECT og_test.ok(
  (SELECT payload_canonical LIKE '%MALFORMED_PRINCIPAL%'
          AND payload_canonical LIKE '%' || og_core.sha256_hex(repeat('x', 1000000)) || '%'
     FROM og_audit.ledger WHERE event_type = 'AUTH_EVENT' ORDER BY event_sequence DESC LIMIT 1),
  '...but the denial is still evidenced, by a SHA-256 of what was presented');

-- A principal id that would be a valid key is unaffected.
SET ROLE openguard_app;
DO $$
BEGIN
  PERFORM og_test.ok(NOT og_core.authenticate('nobody', 'TEST_SMARTCARD'), 'a well-formed unknown principal is still denied');
END $$;
RESET ROLE;
SELECT og_test.ok(
  (SELECT actor_id = 'nobody' AND payload_canonical LIKE '%UNKNOWN_PRINCIPAL%'
     FROM og_audit.ledger WHERE event_type = 'AUTH_EVENT' ORDER BY event_sequence DESC LIMIT 1),
  '...and recorded under the id it presented');

-- Control characters and newlines cannot be smuggled into actor_id (log forging).
SET ROLE openguard_app;
DO $$
BEGIN
  PERFORM og_test.ok(NOT og_core.authenticate(E'clin_1\nGRANTED', 'TEST_SMARTCARD'), 'a principal id with a newline is denied');
END $$;
RESET ROLE;
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM og_audit.ledger WHERE actor_id ~ '[[:cntrl:]]' OR payload_canonical ~ '[[:cntrl:]]'),
  '...and no control character reaches the ledger');

-- The auth method and the free-text context fields are bounded too.
SET ROLE openguard_app;
DO $$
BEGIN
  PERFORM og_test.ok(NOT og_core.authenticate('clin_1', repeat('M', 5000)), 'an oversized auth method is denied');
END $$;
DO $$
BEGIN
  PERFORM og_test.ok(NOT og_core.authenticate('clin_1', 'TEST_SMARTCARD', repeat('c', 5000)), 'an oversized source context is denied');
END $$;
DO $$
BEGIN
  PERFORM og_test.ok(NOT og_core.authenticate('clin_1', 'TEST_SMARTCARD', NULL, repeat('r', 5000)), 'an oversized resource scope is denied');
END $$;
DO $$
BEGIN
  PERFORM og_test.ok(og_core.authenticate('clin_1', 'TEST_SMARTCARD', 'WARD_TERMINAL_3', 'session:read'),
                     'bounded context fields are accepted');
END $$;
RESET ROLE;
SELECT og_test.ok(
  (SELECT max(octet_length(payload_canonical)) < 2000 FROM og_audit.ledger WHERE event_type = 'AUTH_EVENT'),
  'no AUTH_EVENT payload exceeds 2 KB');

-- Even the Core's own table rejects an unbounded auth method, whatever path writes it.
SELECT og_test.expect_error(
  $$INSERT INTO og_core.auth_assertion (xact_id, principal_id, auth_method) VALUES ('1'::xid8, 'clin_1', repeat('M', 5000))$$,
  '23514', 'auth_assertion.auth_method is constrained in the table itself');

-- Identifiers are not ledgered, but og_ident is still a store that is never pruned.
SELECT og_test.expect_error(
  format($$SELECT og_core.register_arrival(%L::jsonb, '{}')$$, jsonb_build_object('ref', repeat('9', 10000))),
  '23514', 'an oversized identifier object is rejected');

SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_audit.verify_chain()), 'the ledger verifies clean');
