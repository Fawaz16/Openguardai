#!/usr/bin/env bash
# Tests for Domain Pack #1's application layer: matcher, scheduler, console, telemetry.
#
#   packs/openguard-fasttrack-flow/tests/run.sh
#
# Throwaway cluster (Unix socket only), Core migrated, Pack loaded by a login
# that holds nothing but openguard_governance, a test identity key registered
# by the owner, and the Core switched to SIGNED identity, as a deployment would be.
# Synthetic data only. No network: the Claude backend is tested against a local fake.

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACK="$(dirname "$HERE")"
CORE="$(cd "$PACK/../../core" && pwd)"
# shellcheck source=../../../core/lib/pg_env.sh
source "$CORE/lib/pg_env.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ft-app-test.XXXXXX")"
PORT="${FT_APP_TEST_PORT:-54331}"
cleanup() {
  "$PG_BIN/pg_ctl" -D "$WORK/data" stop -m immediate >/dev/null 2>&1 || true
  if [[ "${OG_KEEP:-0}" == "1" ]]; then echo "kept cluster at $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

"$PG_BIN/initdb" -D "$WORK/data" -U og_app_super -A trust -E UTF8 --locale=C >/dev/null
"$PG_BIN/pg_ctl" -D "$WORK/data" -l "$WORK/postgres.log" -w \
  -o "-k $WORK -c listen_addresses= -p $PORT" start >/dev/null
export PGHOST="$WORK" PGPORT="$PORT" PGUSER=og_app_super PGDATABASE=postgres
"$PG_BIN/createdb" ft_app
export PGDATABASE=ft_app

"$CORE/migrate.sh" >"$WORK/migrate.out" 2>&1 || { cat "$WORK/migrate.out"; exit 1; }

# Each plane gets its own login, holding only its plane role.
"${PSQL[@]}" -c "CREATE ROLE ft_pack_loader LOGIN IN ROLE openguard_governance;
                 CREATE ROLE ft_console    LOGIN IN ROLE openguard_app;
                 CREATE ROLE ft_matcher    LOGIN IN ROLE openguard_guidance;"
PGUSER=ft_pack_loader "${PSQL[@]}" -f "$PACK/pack.sql"

# Test identity key, registered by the owner. Synthetic: generated per run.
FT_TEST_KEY_ID=ktest
FT_TEST_KEY_HEX="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export FT_TEST_KEY_ID FT_TEST_KEY_HEX
"${PSQL[@]}" -v kid="$FT_TEST_KEY_ID" -v hex="$FT_TEST_KEY_HEX" -f - <<'SQL'
SET ROLE openguard_owner;
SELECT og_core.register_idp_key(:'kid', decode(:'hex', 'hex'));
RESET ROLE;
SET ROLE openguard_governance;
DO $$ BEGIN
  PERFORM og_core.authenticate('ft_gov_lead', 'TEST_SMARTCARD');
  PERFORM og_core.require_signed_identity();
END $$;
RESET ROLE;
SET ROLE openguard_app;
SELECT og_core.set_shift('ft_nurse_1', 'QUAL_CHAIR', true);
SQL

export PGUSER=ft_console FT_MATCHER_PGUSER=ft_matcher
cd "$PACK"
if python3 -m unittest discover -s tests -t . -v >"$WORK/unittest.log" 2>&1; then
  # unittest's own summary: a test that prints to stdout can split its " ... ok" line.
  n="$(sed -nE 's/^Ran ([0-9]+) tests? in .*/\1/p' "$WORK/unittest.log")"
  echo "PASSED  $n application tests for openguard-fasttrack-flow"
else
  cat "$WORK/unittest.log"
  echo "FAILED  application tests"
  exit 1
fi
