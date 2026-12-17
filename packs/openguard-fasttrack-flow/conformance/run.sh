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
#      with and without the Pack
#   A-D. conformance.sql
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
# E1. Static: the Pack is governed content and nothing else.
# ---------------------------------------------------------------------------
# Strip -- comments, then look for anything that changes structure, privilege or identity.
stripped="$(sed -e 's/--.*$//' "$PACK_SQL")"
forbidden='\b(CREATE|ALTER|DROP|GRANT|REVOKE|TRUNCATE|COPY|SECURITY[[:space:]]+DEFINER|SESSION[[:space:]]+AUTHORIZATION|session_replication_role|EXECUTE|LOAD|dblink|lo_import|pg_read_file)\b'
if hits="$(grep -nEi "$forbidden" <<<"$stripped")"; then
  echo "$hits" | sed 's/^/  /'
  fail "pack.sql contains a statement that could change a Core control (GRD-06 rule 3)"
fi
pass "E1 pack.sql contains no DDL, grant, role switch or dynamic SQL"
if grep -Ei '\bSET[[:space:]]+ROLE' <<<"$stripped" | grep -viqE '\bSET[[:space:]]+ROLE[[:space:]]+openguard_governance[[:space:]]*;'; then
  fail "pack.sql switches to a role other than openguard_governance"
fi
pass "E1 pack.sql acts only as openguard_governance"

# ---------------------------------------------------------------------------
# E2. Load the Pack as a login that holds nothing but openguard_governance.
# ---------------------------------------------------------------------------
"${PSQL[@]}" -c "CREATE ROLE ft_pack_loader LOGIN NOINHERIT IN ROLE openguard_governance;"
if ! PGUSER=ft_pack_loader "${PSQL[@]}" -f "$PACK_SQL" >"$WORK/pack.out" 2>&1; then
  sed 's/^/  /' "$WORK/pack.out" | head -5
  fail "the Pack does not load with governance privileges alone"
fi
pass "E2 the Pack loads through the governance role alone (no owner, no superuser)"

# ---------------------------------------------------------------------------
# E3. The Core's controls are byte-identical with and without the Pack.
# ---------------------------------------------------------------------------
PGDATABASE=ft_core_only "${PSQL[@]}" -f "$HERE/fingerprint.sql" >"$WORK/fp.core"
"${PSQL[@]}" -f "$HERE/fingerprint.sql" >"$WORK/fp.pack"
if ! diff -u "$WORK/fp.core" "$WORK/fp.pack" >"$WORK/fp.diff"; then
  sed 's/^/  /' "$WORK/fp.diff" | head -20
  fail "the Pack changed a Core control (GRD-06 rule 3: enforcement may only go up)"
fi
[[ "$(wc -l <"$WORK/fp.core")" -gt 500 ]] || fail "fingerprint is implausibly small; the check would be vacuous"
pass "E3 Core catalogue identical with and without the Pack ($(wc -l <"$WORK/fp.core" | tr -d ' ') control lines)"
[[ "$("${PSQL[@]}" -tA -c "SELECT count(*) FROM pg_db_role_setting")" == "0" ]] \
  || fail "a database or role setting was added (could disable triggers for new sessions)"
pass "E3 no database or role setting was added"
[[ "$("${PSQL[@]}" -tA -c "SELECT mode FROM og_core.identity_policy")" =~ ^(ASSERTED|SIGNED)$ ]] || fail "identity policy missing"
pass "E3 the identity policy is intact"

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
