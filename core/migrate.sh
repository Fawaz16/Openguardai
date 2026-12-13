#!/usr/bin/env bash
# Open Guard AI · Universal Guarded Core — apply the Core to one database.
#
# Connection comes from the standard libpq environment: PGHOST, PGPORT,
# PGDATABASE, PGUSER. PGUSER must be able to create roles (first run on a
# cluster) and grant CREATE on the target database.
#
# Order:
#   1. roles/roles.sql          cluster roles (idempotent)
#   2. migrations/NNN_*.sql     forward-only, each in its own transaction, as openguard_owner
#   3. roles/grants.sql         the entire privilege surface, reapplied every run
#
# Forward-only: an applied migration is recorded with its SHA-256. If an applied
# file later changes, this script refuses to continue. Fix forward with a new file.

set -euo pipefail
CORE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/pg_env.sh
source "$CORE/lib/pg_env.sh"

DB="${PGDATABASE:?set PGDATABASE to the target database}"

"${PSQL[@]}" -f "$CORE/roles/roles.sql"

"${PSQL[@]}" -v db="$DB" -f - <<'SQL'
SET client_min_messages = warning;
GRANT CREATE ON DATABASE :"db" TO openguard_owner;
SET ROLE openguard_owner;
CREATE SCHEMA IF NOT EXISTS og_meta;
CREATE TABLE IF NOT EXISTS og_meta.schema_migration (
  filename   text PRIMARY KEY,
  sha256     text NOT NULL,
  applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
SQL

for f in "$CORE"/migrations/[0-9][0-9][0-9]_*.sql; do
  name="$(basename "$f")"
  sum="$(og_sha256 "$f")"
  applied="$("${PSQL[@]}" -tA -v name="$name" -f - <<'SQL'
SELECT sha256 FROM og_meta.schema_migration WHERE filename = :'name';
SQL
)"
  if [[ -n "$applied" ]]; then
    if [[ "$applied" != "$sum" ]]; then
      echo "openguard: REFUSING — $name changed after it was applied." >&2
      echo "           Migrations are forward-only: add a new numbered file instead." >&2
      exit 4
    fi
    continue
  fi
  {
    echo "SET ROLE openguard_owner;"
    cat "$f"
    printf "\nINSERT INTO og_meta.schema_migration (filename, sha256) VALUES ('%s', '%s');\n" "$name" "$sum"
  } | "${PSQL[@]}" --single-transaction -f -
  echo "applied  $name"
done

{
  echo "SET ROLE openguard_owner;"
  cat "$CORE/roles/grants.sql"
} | "${PSQL[@]}" --single-transaction -f -
echo "applied  roles/grants.sql"
