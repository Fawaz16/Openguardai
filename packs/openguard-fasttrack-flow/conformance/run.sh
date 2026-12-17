#!/usr/bin/env bash
# Conformance for Domain Pack #1. Must pass before this Pack is used anywhere (GRD-06 rule 5).
#
#   packs/openguard-fasttrack-flow/conformance/run.sh
#
# Starts a throwaway PostgreSQL cluster (Unix socket only), migrates the Core,
# loads the Pack through the governance path, and runs:
#   E. enforcement may only go up (GRD-06 rule 3): the Pack is loaded by a login
#      holding nothing but openguard_governance, pack.sql contains no statement
#      that could change a control, and the Core's catalogue is byte-identical
#      with and without the Pack. Shared with every pack: assurance/conformance/enforcement.sh
#   A-D. conformance.sql (this Pack's own content; the pack-agnostic suite is
#      assurance/conformance/run.sh)
# Environment: PG_BIN (PostgreSQL bin dir), OG_KEEP=1 (keep the cluster),
#              FT_PACK_SQL (a pack file to test instead of pack.sql, e.g. a mutation).

set -euo pipefail
shopt -s nullglob
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACK="$(dirname "$HERE")"
CORE="$(cd "$PACK/../../core" && pwd)"
PACK_SQL="${FT_PACK_SQL:-$PACK/pack.sql}"
# shellcheck source=../../../core/lib/pg_env.sh
source "$CORE/lib/pg_env.sh"
# shellcheck source=../../../assurance/conformance/enforcement.sh
source "$PACK/../../assurance/conformance/enforcement.sh"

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

fail() { echo; echo "FAILED  $*"; exit 1; }

"$PG_BIN/initdb" -D "$WORK/data" -U og_pack_super -A trust -E UTF8 --locale=C >/dev/null
"$PG_BIN/pg_ctl" -D "$WORK/data" -l "$WORK/postgres.log" -w \
  -o "-k $WORK -c listen_addresses= -p $PORT" start >/dev/null

export PGHOST="$WORK" PGPORT="$PORT" PGUSER=og_pack_super PGDATABASE=postgres

# Two databases: the Core alone, and the Core with this Pack.
"$PG_BIN/createdb" ft_core_only
"$PG_BIN/createdb" ft_conformance
PGDATABASE=ft_core_only "$CORE/migrate.sh" >"$WORK/migrate0.out" 2>&1 || { cat "$WORK/migrate0.out"; exit 1; }
export PGDATABASE=ft_conformance
"$CORE/migrate.sh" >"$WORK/migrate.out" 2>&1 || { cat "$WORK/migrate.out"; exit 1; }
"${PSQL[@]}" -f "$CORE/tests/lib/helpers.sql"

e_pass=0
pass() { echo "PASS  $*" >&2; e_pass=$((e_pass + 1)); }

# ---------------------------------------------------------------------------
# E. Enforcement may only go up (GRD-06 rule 3). Shared with every pack:
#    assurance/conformance/enforcement.sh (static scan, governance-only load,
#    catalogue fingerprint).
# ---------------------------------------------------------------------------
og_e1_static "$PACK_SQL"
og_e2_load ft_conformance "$PACK_SQL" "$WORK/pack.out"
og_e3_catalog ft_core_only ft_conformance "$WORK"

# ---------------------------------------------------------------------------
# A-D. conformance.sql
# ---------------------------------------------------------------------------
log="$WORK/conformance.log"
if "${PSQL[@]}" -f "$HERE/conformance.sql" >"$WORK/conformance.out" 2>"$log"; then
  n="$(grep -c 'PASS  ' "$log" || true)"
  echo
  echo "PASSED  $((n + e_pass)) conformance assertions for openguard-fasttrack-flow"
else
  n="$(grep -c 'PASS  ' "$log" || true)"
  echo
  echo "FAILED  conformance after $((n + e_pass)) assertions:"
  grep -E 'FAIL|ERROR' "$log" | sed 's/^/  /' | head -5
  exit 1
fi
