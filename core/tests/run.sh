#!/usr/bin/env bash
# Open Guard AI · Universal Guarded Core — guardrail test suite.
#
#   core/tests/run.sh
#
# Starts a throwaway PostgreSQL cluster (Unix socket only, no TCP listener) in a
# temporary directory, applies the Core, and runs:
#   1. tests/sql/*.sql          guardrail invariant tests, each in a fresh database
#   2. tests/concurrency/       parallel allocations against the ratio lock
#   3. tests/verifier/          the independent Python ledger verifier, incl. tamper cases
# The cluster is stopped and deleted on exit.
#
# Environment: PG_BIN (PostgreSQL bin dir), OG_KEEP=1 (keep the cluster for inspection).

set -euo pipefail
shopt -s nullglob
TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE="$(dirname "$TESTS")"
# shellcheck source=../lib/pg_env.sh
source "$CORE/lib/pg_env.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/openguard-test.XXXXXX")"
PORT="${OG_TEST_PORT:-54329}"

cleanup() {
  "$PG_BIN/pg_ctl" -D "$WORK/data" stop -m immediate >/dev/null 2>&1 || true
  if [[ "${OG_KEEP:-0}" == "1" ]]; then
    echo "kept test cluster at $WORK"
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

"$PG_BIN/initdb" -D "$WORK/data" -U og_test_super -A trust -E UTF8 --locale=C >/dev/null
"$PG_BIN/pg_ctl" -D "$WORK/data" -l "$WORK/postgres.log" -w \
  -o "-k $WORK -c listen_addresses= -p $PORT -c max_connections=60" start >/dev/null

export PGHOST="$WORK" PGPORT="$PORT" PGUSER=og_test_super
export OG_TEST_WORK="$WORK"

"$PG_BIN/createdb" og_template
PGDATABASE=og_template "$CORE/migrate.sh" >/dev/null
"${PSQL[@]}" -d og_template -f "$TESTS/lib/helpers.sql"

total_pass=0
failed=0

# Fresh database cloned from the template.
og_fresh_db() {
  "$PG_BIN/dropdb" --if-exists "$1" >/dev/null 2>&1
  "$PG_BIN/createdb" -T og_template "$1"
}
export -f og_fresh_db

for f in "$TESTS"/sql/[0-9]*.sql; do
  name="$(basename "$f" .sql)"
  og_fresh_db "t_$name"
  log="$WORK/$name.log"
  if (cd "$TESTS/sql" && "${PSQL[@]}" -d "t_$name" -f "$f") >"$log.out" 2>"$log"; then
    n="$(grep -c 'PASS  ' "$log" || true)"
    total_pass=$((total_pass + n))
    printf '  ok    %-34s %3d assertions\n' "$name" "$n"
  else
    n="$(grep -c 'PASS  ' "$log" || true)"
    total_pass=$((total_pass + n))
    failed=$((failed + 1))
    printf '  FAIL  %-34s after %d assertions\n' "$name" "$n"
    grep -E 'FAIL|ERROR' "$log" | sed 's/^/          /' | head -5
  fi
done

for script in "$TESTS"/concurrency/*.sh "$TESTS"/verifier/*.sh; do
  name="$(basename "$script" .sh)"
  log="$WORK/$name.log"
  if bash "$script" >"$log" 2>&1; then
    n="$(grep -c 'PASS  ' "$log" || true)"
    total_pass=$((total_pass + n))
    printf '  ok    %-34s %3d assertions\n' "$name" "$n"
  else
    n="$(grep -c 'PASS  ' "$log" || true)"
    total_pass=$((total_pass + n))
    failed=$((failed + 1))
    printf '  FAIL  %-34s after %d assertions\n' "$name" "$n"
    grep -E 'FAIL|ERROR|Error' "$log" | sed 's/^/          /' | head -5
  fi
done

echo
if [[ "$failed" -eq 0 ]]; then
  echo "PASSED  $total_pass assertions"
else
  echo "FAILED  $failed suite(s); $total_pass assertions passed before failure"
  exit 1
fi
