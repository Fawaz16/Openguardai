#!/usr/bin/env bash
# The independent verifier (core/audit/verify_ledger.py) and external anchoring.
#
# 1. Cross-implementation agreement: Python recomputes every SHA-256 and
#    re-canonicalises every payload with no shared code, and agrees with the DB.
# 2. Tampering with an export is detected.
# 3. Tail truncation passes the chain walk (a shorter valid chain is still a
#    valid chain) but is caught by an anchor.
# 4. A superuser rewrites history from the middle and re-hashes everything after
#    it. The chain is internally consistent, so the in-database verifier passes;
#    only the anchor catches it. This is why §3.2(b) requires external anchoring.
# Run by tests/run.sh, which provides the cluster environment.

set -euo pipefail
TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE="$(dirname "$TESTS")"
# shellcheck source=../../lib/pg_env.sh
source "$CORE/lib/pg_env.sh"
PYTHON="${PYTHON:-python3}"
DIR="$OG_TEST_WORK/verifier"
mkdir -p "$DIR"

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; exit 1; }

export PGDATABASE=verifier
og_fresh_db verifier
"${PSQL[@]}" -f "$TESTS/fixtures/synthetic_pack.sql" >/dev/null
for _ in 1 2 3; do "${PSQL[@]}" -tA -c "SELECT og_test.signed_action()" >/dev/null; done
"${PSQL[@]}" -c "SELECT og_core.allocate_resource(1, 'CHAIR-01')" >/dev/null
"${PSQL[@]}" -c "SELECT og_core.run_firewall(og_test.arrive(og_test.clear_intake() || '{\"flag_alpha\":true}'))" >/dev/null

# --- 1. Agreement on a clean chain --------------------------------------------
"$CORE/audit/export_ledger.sh" > "$DIR/ledger.csv"
rows=$(($(wc -l < "$DIR/ledger.csv") - 1))
"$PYTHON" "$CORE/audit/verify_ledger.py" "$DIR/ledger.csv" --run-log "$DIR/runs.jsonl" >/dev/null 2>&1 \
  || fail "independent verifier rejected a clean chain"
pass "independent verifier recomputes all $rows SHA-256 hashes and agrees with the database"
pass "independent verifier re-canonicalises every payload byte-for-byte (cross-implementation serialisation)"

"$CORE/audit/anchor.sh" >> "$DIR/anchors.jsonl"
"$CORE/audit/verify.sh" --anchors "$DIR/anchors.jsonl" --run-log "$DIR/runs.jsonl" >/dev/null 2>&1 \
  || fail "scheduled verification job failed on a clean chain"
pass "scheduled job: both verifiers and the anchor agree on a clean chain"

[[ "$(wc -l < "$DIR/runs.jsonl" | tr -d ' ')" == "2" ]] || fail "verification runs were not logged"
grep -q '"result": "PASS"' "$DIR/runs.jsonl" || fail "run log lacks a PASS record"
pass "verification runs are logged to a store separate from the ledger"

# Canonical serialisation edge cases, Python against PostgreSQL.
for doc in '{"b":1,"a":2,"aa":{"z":[3,2,1],"y":null}}' '{"a":1,"B":2}' \
           '{"x":1.50,"y":1e2,"z":-0.0,"w":0.000100,"v":-12.30,"u":123456789012345678901234567890}' \
           '{"s":"line\nbreak \"q\" é \u0001 /   😀"}' '[[],{},true,false,null,0]'; do
  pg=$("${PSQL[@]}" -tA -v doc="$doc" -f - <<'SQL'
SELECT og_audit.canonical_json(:'doc'::jsonb);
SQL
)
  py=$(DOC="$doc" "$PYTHON" -B -c '
import os, sys
sys.path.insert(0, sys.argv[1])
import verify_ledger as v
print(v.canonical(v.parse_payload(os.environ["DOC"])))' "$CORE/audit")
  [[ "$pg" == "$py" ]] || fail "canonical form differs: pg=$pg python=$py"
done
pass "PostgreSQL and Python produce byte-identical canonical JSON on edge cases (key order, numbers, escapes, emoji)"

# --- 2. Tampering with an export ---------------------------------------------
"$PYTHON" - "$DIR/ledger.csv" "$DIR/tampered.csv" <<'PY'
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1], newline="", encoding="utf-8")))
for r in rows:
    if r["event_type"] == "HITL_DECISION":
        r["payload_canonical"] = r["payload_canonical"].replace('"ACCEPT"', '"REJECT"')
        break
w = csv.DictWriter(open(sys.argv[2], "w", newline="", encoding="utf-8"), fieldnames=list(rows[0].keys()))
w.writeheader(); w.writerows(rows)
PY
out=$("$PYTHON" "$CORE/audit/verify_ledger.py" "$DIR/tampered.csv" 2>/dev/null) && fail "tampered export passed verification"
grep -q ENTRY_HASH_MISMATCH <<<"$out" || fail "tampered export not reported as ENTRY_HASH_MISMATCH"
pass "a sign-off rewritten from ACCEPT to REJECT in an export is detected"

# --- 3. Tail truncation --------------------------------------------------------
head -n "$rows" "$DIR/ledger.csv" > "$DIR/truncated.csv"   # header + all but the last row
"$PYTHON" "$CORE/audit/verify_ledger.py" "$DIR/truncated.csv" >/dev/null 2>&1 \
  || fail "expected a truncated chain to pass the chain walk alone"
pass "limitation demonstrated: a truncated tail is still a valid chain without an anchor"
out=$("$PYTHON" "$CORE/audit/verify_ledger.py" "$DIR/truncated.csv" --anchors "$DIR/anchors.jsonl" 2>/dev/null) \
  && fail "truncation passed despite the anchor"
grep -q ANCHOR_MISSING <<<"$out" || fail "truncation not reported as ANCHOR_MISSING"
pass "the anchor detects tail truncation"

# --- 4. Consistent rewrite of history by a superuser ---------------------------
k=$("${PSQL[@]}" -tA -c "SELECT min(event_sequence) FROM og_audit.ledger WHERE event_type = 'HITL_DECISION'")
"${PSQL[@]}" -v k="$k" -f - <<'SQL' >/dev/null
SET session_replication_role = replica;
CREATE TEMP TABLE forged AS SELECT * FROM og_audit.ledger ORDER BY event_sequence;
UPDATE forged SET payload_canonical = replace(payload_canonical, '"ACCEPT"', '"REJECT"') WHERE event_sequence = :k;
DO $$
DECLARE
  r record;
  v_prev bytea;
BEGIN
  FOR r IN SELECT * FROM forged ORDER BY event_sequence LOOP
    IF v_prev IS NOT NULL THEN
      UPDATE forged SET prev_entry_hash = v_prev WHERE event_sequence = r.event_sequence;
      r.prev_entry_hash := v_prev;
    END IF;
    v_prev := og_audit.compute_entry_hash(r.prev_entry_hash, r.event_sequence, r.event_type::text,
                r.session_uuid, r.actor_id, r.event_timestamp_utc, r.payload_canonical);
    UPDATE forged SET entry_hash = v_prev WHERE event_sequence = r.event_sequence;
  END LOOP;
END $$;
DELETE FROM og_audit.ledger;
INSERT INTO og_audit.ledger SELECT * FROM forged;
SET session_replication_role = origin;
SQL
findings=$("${PSQL[@]}" -tA -c "SELECT count(*) FROM og_audit.verify_chain()")
[[ "$findings" == "0" ]] || fail "expected the in-database verifier to be blind to a consistent rewrite (got $findings findings)"
pass "limitation demonstrated: a consistent superuser rewrite passes the in-database chain walk"

out=$("$CORE/audit/verify.sh" --anchors "$DIR/anchors.jsonl" 2>/dev/null) && fail "consistent rewrite passed despite the anchor"
grep -q ANCHOR_MISMATCH <<<"$out" || fail "rewrite not reported as ANCHOR_MISMATCH"
pass "the external anchor detects the consistent rewrite: §3.2(b) anchoring is what makes wholesale rewriting detectable"
