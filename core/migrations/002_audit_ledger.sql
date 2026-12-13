-- 002 · Tamper-evident audit ledger (Phase 1 doc 02 §3.2).
--
-- Guarantee: tamper-EVIDENCE, not tamper-proofness. A superuser can destroy
-- data or disable triggers; they cannot alter the record without detection by
-- the chain verifier, and cannot rewrite the whole chain without detection by
-- an external anchor.

CREATE TYPE og_audit.event_type AS ENUM (
  -- The five mandatory event types (§3.3)
  'AUTH_EVENT',
  'TRIAGE_RULE_EVALUATION',
  'AI_INFERENCE',
  'HITL_DECISION',
  'CAPACITY_STATE_CHANGE',
  -- Supporting types. KPI-01 and KPI-02 start their clocks at arrival; governance
  -- changes are versioned in the ledger (GRD-02, GRD-05, doc 01 §4.3).
  'ARRIVAL_REGISTERED',
  'ACTION_COMMITTED',
  'GOVERNANCE_CHANGE'
);

-- ---------------------------------------------------------------------------
-- Canonical serialisation (§3.2(b)): a payload must serialise byte-identically
-- on every verification run. Rules:
--   * objects: keys sorted by UTF-8 byte order (COLLATE "C"), no whitespace
--   * arrays: element order preserved
--   * numbers: plain decimal, trailing zeros trimmed, no exponent, -0 -> 0
--   * strings: JSON escaping of " \ and control characters only; UTF-8 otherwise
-- The independent verifier (core/audit/verify_ledger.py) implements the same rules.
-- ---------------------------------------------------------------------------
CREATE FUNCTION og_audit.canonical_json(j jsonb) RETURNS text
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  t text := jsonb_typeof(j);
  r text;
  n numeric;
BEGIN
  IF t = 'object' THEN
    SELECT '{' || coalesce(string_agg(to_json(k)::text || ':' || og_audit.canonical_json(v), ','
                                      ORDER BY k COLLATE "C"), '') || '}'
      INTO r
      FROM jsonb_each(j) AS e(k, v);
    RETURN r;
  ELSIF t = 'array' THEN
    SELECT '[' || coalesce(string_agg(og_audit.canonical_json(v), ',' ORDER BY i), '') || ']'
      INTO r
      FROM jsonb_array_elements(j) WITH ORDINALITY AS a(v, i);
    RETURN r;
  ELSIF t = 'string' THEN
    RETURN to_json(j #>> '{}')::text;
  ELSIF t = 'number' THEN
    n := trim_scale((j #>> '{}')::numeric);
    IF n = 0 THEN
      RETURN '0';
    END IF;
    RETURN n::text;
  ELSE
    RETURN j::text;  -- true, false, null
  END IF;
END
$$;

-- Length-prefixed field framing. §3.2(b) specifies concatenation; plain
-- concatenation is ambiguous at field boundaries ("ab"||"c" = "a"||"bc"), so
-- every variable-length field is prefixed with its 4-byte big-endian byte length.
-- This is stricter than the specification, which GRD-06 permits.
CREATE FUNCTION og_audit.frame(t text) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT int4send(octet_length(convert_to(t, 'UTF8'))) || convert_to(t, 'UTF8')
$$;

-- Fixed timestamp form used in hashing: UTC, microsecond precision.
CREATE FUNCTION og_audit.ts_text(ts timestamptz) RETURNS text
LANGUAGE sql STABLE STRICT
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
$$;

--   entry_hash = SHA256( prev_entry_hash                 32 bytes; genesis = 0x00 * 32
--                     || int8(event_sequence)            8 bytes big-endian
--                     || frame(event_type)
--                     || frame(session_uuid or '')
--                     || frame(actor_id)
--                     || frame(event_timestamp_utc)
--                     || frame(canonical_payload_json) )
CREATE FUNCTION og_audit.compute_entry_hash(
  p_prev bytea, p_seq bigint, p_type text, p_session uuid,
  p_actor text, p_ts timestamptz, p_payload text
) RETURNS bytea
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT sha256(
       p_prev
    || int8send(p_seq)
    || og_audit.frame(p_type)
    || og_audit.frame(coalesce(p_session::text, ''))
    || og_audit.frame(p_actor)
    || og_audit.frame(og_audit.ts_text(p_ts))
    || og_audit.frame(p_payload))
$$;

CREATE TABLE og_audit.ledger (
  event_sequence      bigint PRIMARY KEY CHECK (event_sequence >= 1),
  prev_entry_hash     bytea  NOT NULL CHECK (octet_length(prev_entry_hash) = 32),
  entry_hash          bytea  NOT NULL UNIQUE CHECK (octet_length(entry_hash) = 32),
  event_type          og_audit.event_type NOT NULL,
  session_uuid        uuid,
  actor_id            text NOT NULL CHECK (actor_id <> ''),
  event_timestamp_utc timestamptz NOT NULL,
  payload_canonical   text NOT NULL
);

COMMENT ON TABLE og_audit.ledger IS
  'Append-only. Written only by og_audit.append_event, called from Core triggers and functions. '
  'UPDATE/DELETE/TRUNCATE are revoked from every role and blocked by trigger for every role.';

CREATE INDEX ledger_session_idx ON og_audit.ledger (session_uuid, event_sequence);
CREATE INDEX ledger_type_idx    ON og_audit.ledger (event_type, event_sequence);

CREATE TRIGGER ledger_no_update_delete
  BEFORE UPDATE OR DELETE ON og_audit.ledger
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();
CREATE TRIGGER ledger_no_truncate
  BEFORE TRUNCATE ON og_audit.ledger
  FOR EACH STATEMENT EXECUTE FUNCTION og_core.forbid_mutation();

-- The single write path into the ledger. Hash and sequence are assigned inside
-- the inserting transaction, never by application code (§3.2(b)).
--
-- Appends are serialised by a transaction-scoped advisory lock so that
-- event_sequence is gap-free and each entry commits to its committed
-- predecessor. Callers must run at READ COMMITTED (the PostgreSQL default); at
-- stricter isolation a stale snapshot surfaces as a primary-key conflict, which
-- fails safe.
CREATE FUNCTION og_audit.append_event(
  p_type og_audit.event_type, p_session uuid, p_actor text, p_payload jsonb
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_seq     bigint;
  v_prev    bytea;
  v_prev_ts timestamptz;
  v_ts      timestamptz;
  v_payload text;
BEGIN
  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION USING ERRCODE = 'OG002', MESSAGE = 'ledger payload must be a JSON object';
  END IF;
  IF p_actor IS NULL OR p_actor = '' THEN
    RAISE EXCEPTION USING ERRCODE = 'OG002', MESSAGE = 'ledger actor is required';
  END IF;

  PERFORM pg_advisory_xact_lock(4207150001);

  SELECT l.event_sequence, l.entry_hash, l.event_timestamp_utc
    INTO v_seq, v_prev, v_prev_ts
    FROM og_audit.ledger l
   ORDER BY l.event_sequence DESC
   LIMIT 1;
  IF NOT FOUND THEN
    v_seq  := 0;
    v_prev := decode(repeat('00', 32), 'hex');
  END IF;
  v_seq := v_seq + 1;

  -- Single server-side clock, non-decreasing along the chain (doc 01 §4.4).
  v_ts := clock_timestamp();
  IF v_prev_ts IS NOT NULL AND v_ts < v_prev_ts THEN
    v_ts := v_prev_ts;
  END IF;

  v_payload := og_audit.canonical_json(p_payload);

  INSERT INTO og_audit.ledger
    (event_sequence, prev_entry_hash, entry_hash, event_type, session_uuid,
     actor_id, event_timestamp_utc, payload_canonical)
  VALUES
    (v_seq, v_prev,
     og_audit.compute_entry_hash(v_prev, v_seq, p_type::text, p_session, p_actor, v_ts, v_payload),
     p_type, p_session, p_actor, v_ts, v_payload);

  RETURN v_seq;
END
$$;

-- Flat text export for the independent verifier and for anchoring.
CREATE VIEW og_audit.ledger_export AS
SELECT l.event_sequence,
       encode(l.prev_entry_hash, 'hex')  AS prev_entry_hash,
       encode(l.entry_hash, 'hex')       AS entry_hash,
       l.event_type::text                AS event_type,
       coalesce(l.session_uuid::text, '') AS session_uuid,
       l.actor_id,
       og_audit.ts_text(l.event_timestamp_utc) AS event_timestamp_utc,
       l.payload_canonical
  FROM og_audit.ledger l;

-- The current chain head: what an external anchor publishes (§3.2(b)).
CREATE VIEW og_audit.ledger_head AS
SELECT l.event_sequence, encode(l.entry_hash, 'hex') AS entry_hash
  FROM og_audit.ledger l
 ORDER BY l.event_sequence DESC
 LIMIT 1;

-- In-database chain verification. Read-only (SECURITY INVOKER, STABLE): run as
-- openguard_verifier it holds no write privilege, so verification cannot write.
-- Detects: payload/field alteration, deletion (gap), genesis failure,
-- re-hashed single-entry forgery (predecessor mismatch), clock regression, and
-- GRD-02 ordering violations replayed from the ledger alone.
-- Does NOT detect a consistent rewrite of the whole chain, or truncation of its
-- tail. Only an external anchor detects those; see core/audit/verify_ledger.py.
CREATE FUNCTION og_audit.verify_chain()
RETURNS TABLE (seq bigint, finding text, detail text)
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  r          og_audit.ledger;
  v_expected bigint := 1;
  v_prev     bytea  := decode(repeat('00', 32), 'hex');
  v_prev_ts  timestamptz;
  v_first    boolean := true;
BEGIN
  FOR r IN SELECT * FROM og_audit.ledger l ORDER BY l.event_sequence LOOP
    IF v_first THEN
      IF r.event_sequence <> 1 OR r.prev_entry_hash <> v_prev THEN
        seq := r.event_sequence; finding := 'GENESIS_ANCHOR_FAILURE';
        detail := 'chain does not begin at sequence 1 committing to the all-zero predecessor';
        RETURN NEXT;
      END IF;
    ELSE
      IF r.event_sequence <> v_expected THEN
        seq := r.event_sequence; finding := 'SEQUENCE_GAP';
        detail := format('expected sequence %s; a gap is evidence of deletion', v_expected);
        RETURN NEXT;
      END IF;
      IF r.prev_entry_hash <> v_prev THEN
        seq := r.event_sequence; finding := 'PREDECESSOR_MISMATCH';
        detail := 'prev_entry_hash does not equal the preceding entry_hash';
        RETURN NEXT;
      END IF;
    END IF;

    IF og_audit.compute_entry_hash(r.prev_entry_hash, r.event_sequence, r.event_type::text,
         r.session_uuid, r.actor_id, r.event_timestamp_utc, r.payload_canonical) <> r.entry_hash THEN
      seq := r.event_sequence; finding := 'ENTRY_HASH_MISMATCH';
      detail := 'recomputed hash differs from stored entry_hash: the entry was altered';
      RETURN NEXT;
    END IF;

    BEGIN
      IF og_audit.canonical_json(r.payload_canonical::jsonb) <> r.payload_canonical THEN
        seq := r.event_sequence; finding := 'NON_CANONICAL_PAYLOAD';
        detail := 'payload is not in canonical form';
        RETURN NEXT;
      END IF;
    EXCEPTION WHEN others THEN
      seq := r.event_sequence; finding := 'UNPARSEABLE_PAYLOAD'; detail := SQLERRM;
      RETURN NEXT;
    END;

    IF v_prev_ts IS NOT NULL AND r.event_timestamp_utc < v_prev_ts THEN
      seq := r.event_sequence; finding := 'CLOCK_REGRESSION';
      detail := 'timestamp earlier than predecessor';
      RETURN NEXT;
    END IF;

    v_first    := false;
    v_expected := r.event_sequence + 1;
    v_prev     := r.entry_hash;
    v_prev_ts  := r.event_timestamp_utc;
  END LOOP;

  -- GRD-02 ordering, verified after the fact: every AI_INFERENCE must be preceded
  -- by a passing TRIAGE_RULE_EVALUATION for its session, and by no stop.
  RETURN QUERY
  SELECT i.event_sequence,
         'ORDERING_VIOLATION_GRD02'::text,
         format('AI_INFERENCE for session %s without a prior passing evaluation, or after a stop', i.session_uuid)
    FROM og_audit.ledger i
   WHERE i.event_type = 'AI_INFERENCE'
     AND (   NOT EXISTS (SELECT 1 FROM og_audit.ledger t
                          WHERE t.event_type = 'TRIAGE_RULE_EVALUATION'
                            AND t.session_uuid = i.session_uuid
                            AND t.event_sequence < i.event_sequence
                            AND t.payload_canonical::jsonb ->> 'terminal_verdict' = 'PASS')
          OR EXISTS     (SELECT 1 FROM og_audit.ledger t
                          WHERE t.event_type = 'TRIAGE_RULE_EVALUATION'
                            AND t.session_uuid = i.session_uuid
                            AND t.event_sequence < i.event_sequence
                            AND t.payload_canonical::jsonb ->> 'terminal_verdict' = 'STOP'));
END
$$;
