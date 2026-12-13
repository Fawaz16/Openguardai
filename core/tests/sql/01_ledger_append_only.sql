-- §3.2(a) Append-only at the privilege level AND by trigger, for every role.
-- §3.2(b) Genesis anchor, gap-free sequence, hash chaining, canonical serialisation.
\ir ../fixtures/synthetic_pack.sql
SELECT og_test.signed_action() AS a1 \gset
SELECT og_test.signed_action();
SELECT og_core.allocate_resource(:a1, 'CHAIR-01');

-- (a) Privilege layer: every non-owner role is refused by privilege.
DO $$
DECLARE
  r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['openguard_app', 'openguard_guidance', 'openguard_governance',
                           'openguard_verifier', 'openguard_reidentifier'] LOOP
    EXECUTE format('SET ROLE %I', r);
    PERFORM og_test.expect_error($q$UPDATE og_audit.ledger SET actor_id = 'x'$q$, '42501', r || ': UPDATE on ledger refused by privilege');
    PERFORM og_test.expect_error($q$DELETE FROM og_audit.ledger$q$,               '42501', r || ': DELETE on ledger refused by privilege');
    PERFORM og_test.expect_error($q$TRUNCATE og_audit.ledger$q$,                  '42501', r || ': TRUNCATE on ledger refused by privilege');
    PERFORM og_test.expect_error(
      $q$INSERT INTO og_audit.ledger VALUES (999, '\x00', '\x00', 'AUTH_EVENT', NULL, 'x', now(), '{}')$q$,
      '42501', r || ': direct INSERT into ledger refused by privilege');
    PERFORM og_test.expect_error(
      $q$SELECT og_audit.append_event('HITL_DECISION', NULL, 'forger', '{}'::jsonb)$q$,
      '42501', r || ': cannot append an arbitrary ledger event');
    RESET ROLE;
  END LOOP;
END $$;

-- (a) Trigger layer: privilege is not enough. The owner holds every privilege
-- on its own table and is still refused; so is a superuser.
SET ROLE openguard_owner;
SELECT og_test.expect_error($$UPDATE og_audit.ledger SET actor_id = 'x' WHERE event_sequence = 1$$, 'OG001', 'owner: UPDATE blocked by trigger despite privilege');
SELECT og_test.expect_error($$DELETE FROM og_audit.ledger WHERE event_sequence = 1$$,               'OG001', 'owner: DELETE blocked by trigger despite privilege');
SELECT og_test.expect_error($$TRUNCATE og_audit.ledger$$,                                            'OG001', 'owner: TRUNCATE blocked by trigger despite privilege');
RESET ROLE;
SELECT og_test.expect_error($$UPDATE og_audit.ledger SET actor_id = 'x' WHERE event_sequence = 1$$, 'OG001', 'superuser: UPDATE blocked by trigger');
SELECT og_test.expect_error($$DELETE FROM og_audit.ledger WHERE event_sequence = 1$$,               'OG001', 'superuser: DELETE blocked by trigger');
SELECT og_test.expect_error($$TRUNCATE og_audit.ledger$$,                                            'OG001', 'superuser: TRUNCATE blocked by trigger');

-- Every other Core record of what happened is append-only too (§3.2(c)).
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['og_core.session', 'og_ident.subject_identity', 'og_core.intake_value',
                           'og_core.firewall_evaluation', 'og_core.ai_inference', 'og_core.hitl_decision',
                           'og_core.action', 'og_core.allocation', 'og_core.auth_assertion'] LOOP
    PERFORM og_test.expect_error(format('DELETE FROM %s', t), 'OG001', t || ' is append-only (DELETE)');
    PERFORM og_test.expect_error(format('TRUNCATE %s CASCADE', t), 'OG001', t || ' is append-only (TRUNCATE ... CASCADE)');
  END LOOP;
END $$;
SELECT og_test.expect_error($$UPDATE og_core.hitl_decision SET verdict = 'REJECT'$$, 'OG001', 'a sign-off can never be rewritten, not even by a superuser');

-- (b) Chain structure.
DO $$
BEGIN
  PERFORM og_test.ok(
    (SELECT prev_entry_hash = decode(repeat('00', 32), 'hex') FROM og_audit.ledger WHERE event_sequence = 1),
    'genesis entry commits to the all-zero predecessor');
  PERFORM og_test.ok(
    (SELECT min(event_sequence) = 1 AND max(event_sequence) = count(*) FROM og_audit.ledger),
    'event_sequence is gap-free from 1');
  PERFORM og_test.ok(
    NOT EXISTS (SELECT 1 FROM og_audit.ledger a JOIN og_audit.ledger b ON b.event_sequence = a.event_sequence + 1
                 WHERE b.prev_entry_hash <> a.entry_hash),
    'every entry commits to its predecessor''s hash');
  PERFORM og_test.ok(
    NOT EXISTS (SELECT 1 FROM og_audit.ledger a JOIN og_audit.ledger b ON b.event_sequence = a.event_sequence + 1
                 WHERE b.event_timestamp_utc < a.event_timestamp_utc),
    'server-side timestamps are non-decreasing along the chain');
  PERFORM og_test.ok(NOT EXISTS (SELECT 1 FROM og_audit.verify_chain()), 'verifier: clean chain has no findings');
END $$;

-- (b) A failed transaction leaves no hole: the sequence stays gap-free.
SELECT max(event_sequence) AS before_seq FROM og_audit.ledger \gset
SELECT og_test.expect_error($$SELECT og_core.register_arrival('{}', '{"not_declared": true}')$$, 'OG050', 'rejected arrival rolls back');
SELECT og_test.signed_action();
SELECT og_test.ok(
  (SELECT min(event_sequence) = :before_seq + 1 FROM og_audit.ledger WHERE event_sequence > :before_seq)
  AND NOT EXISTS (SELECT 1 FROM og_audit.verify_chain()),
  'a rolled-back transaction consumes no sequence number');

-- (b) Canonical serialisation: byte-stable and independent of jsonb's internal key order.
SELECT og_test.eq(og_audit.canonical_json('{"b":1,"a":2,"aa":{"z":[3,2,1],"y":null}}'),
                  '{"a":2,"aa":{"y":null,"z":[3,2,1]},"b":1}',
                  'canonical: keys sorted bytewise (jsonb sorts by length first), arrays keep order');
SELECT og_test.eq(og_audit.canonical_json('{"a":1,"B":2}'), '{"B":2,"a":1}',
                  'canonical: bytewise key order regardless of locale collation');
SELECT og_test.eq(og_audit.canonical_json('{"x":1.50,"y":1e2,"z":-0.0,"w":0.000100,"v":-12.30}'),
                  '{"v":-12.3,"w":0.0001,"x":1.5,"y":100,"z":0}',
                  'canonical: numbers in one plain form (trailing zeros, exponent, negative zero)');
SELECT og_test.eq(og_audit.canonical_json(E'{"s":"line\\nbreak \\"q\\" \\u00e9 \\u0001 /"}'),
                  E'{"s":"line\\nbreak \\"q\\" é \\u0001 /"}',
                  'canonical: minimal JSON escaping, UTF-8 passed through');
SELECT og_test.eq(og_audit.canonical_json('[]'), '[]', 'canonical: empty array');
SELECT og_test.eq(og_audit.canonical_json('{}'), '{}', 'canonical: empty object');
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM og_audit.ledger
               WHERE og_audit.canonical_json(payload_canonical::jsonb) <> payload_canonical),
  'canonical: every stored payload is a fixed point of canonicalisation');
