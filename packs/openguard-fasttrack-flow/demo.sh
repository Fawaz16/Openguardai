#!/usr/bin/env bash
# Run Domain Pack #1 end to end on your machine, with synthetic placeholder content.
#
#   packs/openguard-fasttrack-flow/demo.sh                 # stub matcher, no network
#   FT_MATCHER=claude packs/openguard-fasttrack-flow/demo.sh   # Claude matcher (needs ANTHROPIC_API_KEY)
#
# Starts a throwaway PostgreSQL cluster (Unix socket only), migrates the Core,
# loads the Pack as a governance-only login, registers a fresh identity key,
# switches the Core to SIGNED identity, rosters one nurse, then runs:
#   http://127.0.0.1:8765   sign-off console, chair board, telemetry
#   http://127.0.0.1:8766   DEVELOPMENT identity provider (issues tokens to anyone)
# Everything is deleted on Ctrl-C. Nothing listens beyond 127.0.0.1.

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE="$(cd "$HERE/../../core" && pwd)"
# shellcheck source=../../core/lib/pg_env.sh
source "$CORE/lib/pg_env.sh"

CONSOLE_PORT="${FT_CONSOLE_PORT:-8765}"
IDP_PORT="${FT_IDP_PORT:-8766}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/ft-demo.XXXXXX")"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  "$PG_BIN/pg_ctl" -D "$WORK/data" stop -m immediate >/dev/null 2>&1 || true
  rm -rf "$WORK"
  echo "demo stopped and deleted"
}
trap cleanup EXIT INT TERM

"$PG_BIN/initdb" -D "$WORK/data" -U og_demo_super -A trust -E UTF8 --locale=C >/dev/null
"$PG_BIN/pg_ctl" -D "$WORK/data" -l "$WORK/postgres.log" -w -o "-k $WORK -c listen_addresses= -p 54332" start >/dev/null
export PGHOST="$WORK" PGPORT=54332 PGUSER=og_demo_super PGDATABASE=postgres
"$PG_BIN/createdb" ft_demo
export PGDATABASE=ft_demo
"$CORE/migrate.sh" >/dev/null

"${PSQL[@]}" -c "CREATE ROLE ft_pack_loader LOGIN NOINHERIT IN ROLE openguard_governance;
                 CREATE ROLE ft_console     LOGIN NOINHERIT IN ROLE openguard_app;
                 CREATE ROLE ft_matcher     LOGIN NOINHERIT IN ROLE openguard_guidance;"
PGUSER=ft_pack_loader "${PSQL[@]}" -f "$HERE/pack.sql"

umask 077
python3 -c 'import secrets; print(secrets.token_hex(32))' >"$WORK/idp.key"
"${PSQL[@]}" -v hex="$(cat "$WORK/idp.key")" -f - >/dev/null <<'SQL'
SET client_min_messages = warning;
SET ROLE openguard_owner;
SELECT og_core.register_idp_key('dev1', decode(:'hex', 'hex'));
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

cd "$HERE"
FT_IDP_KEY_ID=dev1 FT_IDP_KEY_FILE="$WORK/idp.key" FT_CONSOLE_ORIGIN="http://127.0.0.1:$CONSOLE_PORT" \
  python3 -m app.idp_dev --port "$IDP_PORT" &
PIDS+=("$!")
PGUSER=ft_console FT_MATCHER_PGUSER=ft_matcher FT_IDP_URL="http://127.0.0.1:$IDP_PORT" \
  python3 -m app.console --port "$CONSOLE_PORT" &
PIDS+=("$!")

sleep 1
cat <<EOF

  Open Guard · FastTrack demo (placeholder content, synthetic data)

  Console      http://127.0.0.1:$CONSOLE_PORT
  Identity is SIGNED: asserted logins are refused by the database.
  Sign as ft_clin_1 (clinician) or ft_nurse_1 (nurse) with the "Tap card" button.

  Ctrl-C stops everything and deletes the database.
EOF
wait
