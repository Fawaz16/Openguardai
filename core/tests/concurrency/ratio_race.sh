#!/usr/bin/env bash
# GRD-05 under concurrency: "the locking strategy must prevent concurrent
# allocations from jointly breaching the limit — the check is transactional,
# not advisory."
#
# Scenario A: 16 signed actions race for 16 empty chairs at the same instant.
#             1 nurse x ratio 4 => exactly 4 may win; 12 must fail with OG040.
# Scenario B: the same race while a nurse goes off shift mid-race. Whatever the
#             interleaving, the outcome must never be a SILENT breach: either
#             occupancy is within the final ratio, or the staffing change was
#             ledgered as BREACH.
#
# A barrier (an exclusive advisory lock held by a controller session) releases
# all workers together, so the allocations genuinely contend.
# Run by tests/run.sh, which provides the cluster environment.

set -euo pipefail
TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../../lib/pg_env.sh
source "$TESTS/../lib/pg_env.sh"
N=16
ROUNDS=3

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; exit 1; }

setup_db() {
  og_fresh_db "$1"
  "${PSQL[@]}" -d "$1" -f "$TESTS/fixtures/synthetic_pack.sql" >/dev/null
  for i in $(seq 1 "$N"); do
    "${PSQL[@]}" -d "$1" -tA -c "SELECT og_test.signed_action()" >/dev/null
  done
}

# Launch the barrier, then N workers that block on it, then release.
race() {
  local db="$1" extra="${2:-}"
  local dir="$OG_TEST_WORK/race_$db"
  mkdir -p "$dir"
  "${PSQL[@]}" -d "$db" -c "SELECT pg_advisory_lock(424242)" -c "SELECT pg_sleep(1.5)" >/dev/null &
  # The barrier is reaped by the `wait` below, with the workers.
  sleep 0.4
  for i in $(seq 1 "$N"); do
    chair="CHAIR-$(printf '%02d' "$i")"
    "$PG_BIN/psql" -X -q -d "$db" -v VERBOSITY=verbose -v ON_ERROR_STOP=1 \
      -c "SELECT pg_advisory_lock_shared(424242)" \
      -c "SELECT og_core.allocate_resource($i, '$chair')" >"$dir/w$i.out" 2>"$dir/w$i.err" &
  done
  if [[ -n "$extra" ]]; then
    "$PG_BIN/psql" -X -q -d "$db" -v ON_ERROR_STOP=1 \
      -c "SELECT pg_advisory_lock_shared(424242)" -c "$extra" >"$dir/extra.out" 2>"$dir/extra.err" &
  fi
  wait
  RACE_WINS=$({ grep -L 'ERROR' "$dir"/w*.err || true; } | wc -l | tr -d ' ')
  RACE_OG040=$({ grep -l 'OG040' "$dir"/w*.err || true; } | wc -l | tr -d ' ')
}

for round in $(seq 1 "$ROUNDS"); do
  db="race_a_$round"
  setup_db "$db"
  race "$db"
  occupied=$("${PSQL[@]}" -d "$db" -tA -c "SELECT count(*) FROM og_core.resource WHERE class_code = 'CHAIR' AND state = 'OCCUPIED'")
  [[ "$occupied" == "4" && "$RACE_WINS" == "4" && "$RACE_OG040" == "12" ]] \
    || fail "round $round: expected 4 winners / 12 OG040 / 4 occupied; got $RACE_WINS / $RACE_OG040 / $occupied"
  pass "round $round: $N concurrent allocations against a limit of 4 -> exactly 4 succeed, 12 refused with OG040"

  clean=$("${PSQL[@]}" -d "$db" -tA -c "SELECT NOT EXISTS (SELECT 1 FROM og_audit.verify_chain())")
  [[ "$clean" == "t" ]] || fail "round $round: ledger did not verify clean after the race"
  pass "round $round: ledger is gap-free and verifies clean after concurrent appends"
done

for round in $(seq 1 "$ROUNDS"); do
  db="race_b_$round"
  setup_db "$db"
  "${PSQL[@]}" -d "$db" -c "SELECT og_core.set_shift('nurse_2', 'QUAL_CHAIR', true)" >/dev/null
  race "$db" "SELECT og_core.set_shift('nurse_2', 'QUAL_CHAIR', false)"
  verdict=$("${PSQL[@]}" -d "$db" -tA -f - <<'SQL'
SELECT CASE
  WHEN (SELECT active_occupied <= on_shift_qualified * ratio FROM og_core.class_capacity('CHAIR')) THEN 'WITHIN'
  WHEN EXISTS (SELECT 1 FROM og_audit.ledger
                WHERE event_type = 'CAPACITY_STATE_CHANGE'
                  AND payload_canonical::jsonb ->> 'change' = 'STAFFING'
                  AND payload_canonical::jsonb ->> 'on_shift' = 'false'
                  AND payload_canonical::jsonb ->> 'ratio_evaluation' = 'BREACH') THEN 'BREACH_RAISED'
  ELSE 'SILENT_BREACH' END
SQL
)
  occupied=$("${PSQL[@]}" -d "$db" -tA -c "SELECT active_occupied FROM og_core.class_capacity('CHAIR')")
  [[ "$verdict" != "SILENT_BREACH" ]] || fail "round $round: staffing change and allocations produced a silent breach"
  [[ "$occupied" -le 8 ]] || fail "round $round: $occupied chairs occupied with at most 2 nurses x 4"
  over=$("${PSQL[@]}" -d "$db" -tA -c "SELECT count(*) FROM og_audit.ledger WHERE event_type = 'CAPACITY_STATE_CHANGE' AND payload_canonical::jsonb ->> 'new_state' = 'OCCUPIED' AND payload_canonical::jsonb ->> 'ratio_evaluation' <> 'WITHIN'")
  [[ "$over" == "0" ]] || fail "round $round: $over allocations were committed outside the ratio"
  pass "round $round: nurse leaves mid-race ($occupied occupied, outcome $verdict) -> no allocation committed outside the ratio, no silent breach"
done
