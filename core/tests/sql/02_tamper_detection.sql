-- §3.1: "An audit log the operator can modify is not evidence."
-- A superuser can bypass triggers. These tests do exactly that, and prove each
-- alteration is DETECTED by the in-database verifier.
-- (Consistent whole-chain rewrites and tail truncation need an external
-- anchor: see tests/verifier/verifier_tests.sh.)
\ir ../fixtures/synthetic_pack.sql
SELECT og_test.signed_action();
SELECT og_test.signed_action();

SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_audit.verify_chain()), 'baseline chain verifies clean');

CREATE TEMP TABLE pristine AS SELECT * FROM og_audit.ledger;
CREATE FUNCTION pg_temp.restore() RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  SET LOCAL session_replication_role = replica;
  DELETE FROM og_audit.ledger;
  INSERT INTO og_audit.ledger SELECT * FROM pristine;
END $$;

-- Pick a passing firewall evaluation in the middle of the chain.
SELECT min(event_sequence) AS k FROM og_audit.ledger
 WHERE event_type = 'TRIAGE_RULE_EVALUATION' AND payload_canonical LIKE '%"terminal_verdict":"PASS"%' \gset

-- 1. Alter a payload: rewrite a PASS into a STOP.
SET session_replication_role = replica;
UPDATE og_audit.ledger SET payload_canonical = replace(payload_canonical, '"PASS"', '"STOP"') WHERE event_sequence = :k;
SET session_replication_role = origin;
SELECT og_test.ok(EXISTS (SELECT 1 FROM og_audit.verify_chain() WHERE seq = :k AND finding = 'ENTRY_HASH_MISMATCH'),
                  'altered payload detected at the altered entry');
SELECT pg_temp.restore();

-- 2. Alter metadata: change who acted.
SET session_replication_role = replica;
UPDATE og_audit.ledger SET actor_id = 'someone_else' WHERE event_sequence = :k;
SET session_replication_role = origin;
SELECT og_test.ok(EXISTS (SELECT 1 FROM og_audit.verify_chain() WHERE seq = :k AND finding = 'ENTRY_HASH_MISMATCH'),
                  'altered actor detected');
SELECT pg_temp.restore();

-- 3. Backdate an event.
SET session_replication_role = replica;
UPDATE og_audit.ledger SET event_timestamp_utc = event_timestamp_utc - interval '1 hour' WHERE event_sequence = :k;
SET session_replication_role = origin;
SELECT og_test.ok(EXISTS (SELECT 1 FROM og_audit.verify_chain() WHERE seq = :k AND finding = 'ENTRY_HASH_MISMATCH'),
                  'backdated timestamp detected');
SELECT pg_temp.restore();

-- 4. Delete an entry from the middle.
SET session_replication_role = replica;
DELETE FROM og_audit.ledger WHERE event_sequence = :k;
SET session_replication_role = origin;
SELECT og_test.ok(EXISTS (SELECT 1 FROM og_audit.verify_chain() WHERE seq = :k + 1 AND finding = 'SEQUENCE_GAP'),
                  'deletion detected as a sequence gap');
SELECT og_test.ok(EXISTS (SELECT 1 FROM og_audit.verify_chain() WHERE seq = :k + 1 AND finding = 'PREDECESSOR_MISMATCH'),
                  'deletion detected as a broken predecessor link');
SELECT pg_temp.restore();

-- 5. Delete the genesis entry.
SET session_replication_role = replica;
DELETE FROM og_audit.ledger WHERE event_sequence = 1;
SET session_replication_role = origin;
SELECT og_test.ok(EXISTS (SELECT 1 FROM og_audit.verify_chain() WHERE finding = 'GENESIS_ANCHOR_FAILURE'),
                  'genesis deletion detected');
SELECT pg_temp.restore();

-- 6. Forge one entry AND re-hash it so the entry is self-consistent.
SET session_replication_role = replica;
UPDATE og_audit.ledger
   SET payload_canonical = '{"forged":true}',
       entry_hash = og_audit.compute_entry_hash(prev_entry_hash, event_sequence, event_type::text,
                                                session_uuid, actor_id, event_timestamp_utc, '{"forged":true}')
 WHERE event_sequence = :k;
SET session_replication_role = origin;
SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_audit.verify_chain() WHERE seq = :k AND finding = 'ENTRY_HASH_MISMATCH'),
                  'a re-hashed forgery is self-consistent at the forged entry...');
SELECT og_test.ok(EXISTS (SELECT 1 FROM og_audit.verify_chain() WHERE seq = :k + 1 AND finding = 'PREDECESSOR_MISMATCH'),
                  '...but its successor still commits to the original: detected');
SELECT pg_temp.restore();

-- 7. Reorder history: make an inference appear without its firewall pass.
SELECT min(event_sequence) AS inf FROM og_audit.ledger WHERE event_type = 'AI_INFERENCE' \gset
SET session_replication_role = replica;
UPDATE og_audit.ledger SET payload_canonical = replace(payload_canonical, '"PASS"', '"STOP"')
 WHERE event_type = 'TRIAGE_RULE_EVALUATION' AND event_sequence < :inf
   AND session_uuid = (SELECT session_uuid FROM og_audit.ledger WHERE event_sequence = :inf);
SET session_replication_role = origin;
SELECT og_test.ok(EXISTS (SELECT 1 FROM og_audit.verify_chain() WHERE seq = :inf AND finding = 'ORDERING_VIOLATION_GRD02'),
                  'GRD-02 ordering violation detectable by replaying the chain');
SELECT pg_temp.restore();

SELECT og_test.ok(NOT EXISTS (SELECT 1 FROM og_audit.verify_chain()), 'restored chain verifies clean again');
