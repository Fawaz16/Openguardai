#!/usr/bin/env bash
# Conformance for Domain Pack #1. Must pass before this Pack is used anywhere (GRD-06 rule 5).
#
#   packs/openguard-fasttrack-flow/conformance/run.sh
#
# Starts a throwaway PostgreSQL cluster (Unix socket only), migrates the Core,
# loads the Pack through the governance path, and runs conformance.sql.
# Environment: PG_BIN (PostgreSQL bin dir), OG_KEEP=1 (keep the cluster).

set -euo pipefail
shopt -s nullglob
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACK="$(dirname "$HERE")"
CORE="$(cd "$PACK/../../core" && pwd)"
# shellcheck source=../../../core/lib/pg_env.sh
source "$CORE/lib/pg_env.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ft-conformance.XXXXXX")"
PORT="${FT_TEST_PORT:-54330}"

cleanup() {
  "$PG_BIN/pg_ctl" -D "$WORK/data" stop -m immediate >/dev/null 2>&1 || true
  if [[ "${OG_KEEP:-0}" == "1" ]]; then
    echo "kept conformance cluster at $WORK"
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

"$PG_BIN/initdb" -D "$WORK/data" -U og_pack_super -A trust -E UTF8 --locale=C >/dev/null
"$PG_BIN/pg_ctl" -D "$WORK/data" -l "$WORK/postgres.log" -w \
  -o "-k $WORK -c listen_addresses= -p $PORT" start >/dev/null

export PGHOST="$WORK" PGPORT="$PORT" PGUSER=og_pack_super PGDATABASE=postgres

"$PG_BIN/createdb" ft_conformance
export PGDATABASE=ft_conformance

"$CORE/migrate.sh" >"$WORK/migrate.out" 2>&1 || { cat "$WORK/migrate.out"; exit 1; }
"${PSQL[@]}" -f "$CORE/tests/lib/helpers.sql"
"${PSQL[@]}" -f "$PACK/pack.sql"

log="$WORK/conformance.log"
if "${PSQL[@]}" -f "$HERE/conformance.sql" >"$WORK/conformance.out" 2>"$log"; then
  n="$(grep -c 'PASS  ' "$log" || true)"
  echo
  echo "PASSED  $n conformance assertions for openguard-fasttrack-flow"
else
  n="$(grep -c 'PASS  ' "$log" || true)"
  echo
  echo "FAILED  conformance after $n assertions:"
  grep -E 'FAIL|ERROR' "$log" | sed 's/^/  /' | head -5
  exit 1
fi
