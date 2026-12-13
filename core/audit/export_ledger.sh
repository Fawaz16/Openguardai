#!/usr/bin/env bash
# Export the ledger as CSV, as openguard_verifier (read-only).
# Connection from the libpq environment; the login must be a member of openguard_verifier.
#
#   core/audit/export_ledger.sh > ledger.csv

set -euo pipefail
AUDIT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/pg_env.sh
source "$AUDIT/../lib/pg_env.sh"

"${PSQL[@]}" --csv \
  -c "SET ROLE openguard_verifier" \
  -c "SELECT * FROM og_audit.ledger_export ORDER BY event_sequence"
