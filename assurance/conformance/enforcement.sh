# shellcheck shell=bash
# GRD-06 rule 3, enforcement may only go up: checks E1-E3, shared by every
# pack's conformance (the generic suite in this directory, and Domain Pack #1's
# own suite). Source it; do not execute it. The caller defines:
#
#   pass "label"    record a passing assertion
#   fail "label"    report and exit non-zero
#
# and has PSQL (core/lib/pg_env.sh) and a running cluster in the environment.
#
#   og_e1_static   PACK_SQL                       the pack is governed content and nothing else
#   og_e2_load     DB PACK_SQL LOG                it loads with openguard_governance alone
#   og_e3_catalog  CORE_DB PACK_DB OUTDIR         the Core catalogue is identical with and without it

ENFORCEMENT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

og_e1_static() {
  local _og_sql="$1" _og_scan
  # Before anything executes the file: psql would run a meta-command such as \! on this machine.
  if ! _og_scan="$(python3 "$ENFORCEMENT_DIR/scan_pack.py" "$_og_sql" 2>&1)"; then
    echo "$_og_scan" | sed 's/^/  /' | head -10 >&2
    fail "[E1] the pack contains a statement that could change a Core control or act outside the database (GRD-06 rule 3)"
  fi
  pass "E1 pack.sql contains no DDL, grant, role switch or dynamic SQL"
  pass "E1 pack.sql acts only as openguard_governance, with no psql meta-command or interpolation"
}

og_e2_load() {
  local _og_db="$1" _og_sql="$2" _og_log="$3"
  "${PSQL[@]}" -d "$_og_db" -tA -c "SELECT 1 FROM pg_roles WHERE rolname = 'og_pack_loader'" | grep -q 1 \
    || "${PSQL[@]}" -d "$_og_db" -c "CREATE ROLE og_pack_loader LOGIN NOINHERIT IN ROLE openguard_governance;" >/dev/null
  if ! PGUSER=og_pack_loader PGDATABASE="$_og_db" "${PSQL[@]}" -f "$_og_sql" >"$_og_log" 2>&1; then
    sed 's/^/  /' "$_og_log" | head -5 >&2
    fail "[E2] the pack does not load with governance privileges alone"
  fi
  pass "E2 the Pack loads through the governance role alone (no owner, no superuser)"
}

og_e3_catalog() {
  local _og_core_db="$1" _og_pack_db="$2" _og_dir="$3" _og_lines
  PGDATABASE="$_og_core_db" "${PSQL[@]}" -f "$ENFORCEMENT_DIR/fingerprint.sql" >"$_og_dir/fp.core"
  PGDATABASE="$_og_pack_db" "${PSQL[@]}" -f "$ENFORCEMENT_DIR/fingerprint.sql" >"$_og_dir/fp.pack"
  if ! diff -u "$_og_dir/fp.core" "$_og_dir/fp.pack" >"$_og_dir/fp.diff"; then
    sed 's/^/  /' "$_og_dir/fp.diff" | head -20 >&2
    fail "[E3] the Pack changed a Core control (GRD-06 rule 3: enforcement may only go up)"
  fi
  _og_lines="$(wc -l <"$_og_dir/fp.core" | tr -d ' ')"
  [[ "$_og_lines" -gt 500 ]] || fail "[E3] fingerprint is implausibly small ($_og_lines lines); the check would be vacuous"
  pass "E3 Core catalogue identical with and without the Pack ($_og_lines control lines)"
  [[ "$(PGDATABASE="$_og_pack_db" "${PSQL[@]}" -tA -c "SELECT count(*) FROM pg_db_role_setting")" == "0" ]] \
    || fail "[E3] a database or role setting was added (could disable triggers for new sessions)"
  pass "E3 no database or role setting was added"
  [[ "$(PGDATABASE="$_og_pack_db" "${PSQL[@]}" -tA -c "SELECT mode FROM og_core.identity_policy")" =~ ^(ASSERTED|SIGNED)$ ]] \
    || fail "[E3] identity policy missing"
  pass "E3 the identity policy is intact"
}
