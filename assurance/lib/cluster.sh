# shellcheck shell=bash
# Shared by the assurance runners. Source it; do not execute it.
#
# A throwaway PostgreSQL cluster, the same shape as core/tests/run.sh: Unix
# socket in a private temp directory, no TCP listener, trust auth on that
# socket only, deleted on exit. Synthetic data only. No secret, no network.
#
#   og_cluster_start NAME PORT     sets WORK, PGHOST, PGPORT, PGUSER, PGDATABASE=postgres
#   og_core_template DB            creates DB with the Core migrated and the og_test harness
#   og_load_pack DB PACK_SQL LOG   loads a pack as a login holding only openguard_governance
#
# Environment: PG_BIN, OG_KEEP=1 (keep the cluster for inspection).

ASSURANCE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="$(dirname "$ASSURANCE")"
CORE="$REPO/core"
# shellcheck source=../../core/lib/pg_env.sh
source "$CORE/lib/pg_env.sh"

og_cluster_stop() {
  "$PG_BIN/pg_ctl" -D "$WORK/data" stop -m immediate >/dev/null 2>&1 || true
  if [[ "${OG_KEEP:-0}" == "1" ]]; then
    echo "kept cluster at $WORK" >&2
  else
    rm -rf "$WORK"
  fi
}

og_cluster_start() {
  local name="$1" port="$2"
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/og-$name.XXXXXX")"
  trap og_cluster_stop EXIT
  "$PG_BIN/initdb" -D "$WORK/data" -U og_assure_super -A trust -E UTF8 --locale=C >/dev/null
  "$PG_BIN/pg_ctl" -D "$WORK/data" -l "$WORK/postgres.log" -w \
    -o "-k $WORK -c listen_addresses= -p $port -c max_connections=60" start >/dev/null
  export WORK PGHOST="$WORK" PGPORT="$port" PGUSER=og_assure_super PGDATABASE=postgres
}

og_core_template() {
  local db="$1"
  "$PG_BIN/createdb" "$db"
  PGDATABASE="$db" "$CORE/migrate.sh" >"$WORK/migrate-$db.out" 2>&1 || { cat "$WORK/migrate-$db.out"; return 1; }
  PGDATABASE="$db" "${PSQL[@]}" -f "$CORE/tests/lib/helpers.sql"
}

og_load_pack() {
  local db="$1" pack_sql="$2" log="$3"
  "${PSQL[@]}" -d "$db" -tA -c "SELECT 1 FROM pg_roles WHERE rolname = 'og_pack_loader'" | grep -q 1 \
    || "${PSQL[@]}" -d "$db" -c "CREATE ROLE og_pack_loader LOGIN NOINHERIT IN ROLE openguard_governance;"
  PGUSER=og_pack_loader PGDATABASE="$db" "${PSQL[@]}" -f "$pack_sql" >"$log" 2>&1
}
