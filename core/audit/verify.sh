#!/usr/bin/env bash
# The scheduled verification job (§3.2(b) "continuous verification").
#
#   core/audit/verify.sh [--anchors anchors.jsonl] [--run-log runs.jsonl]
#
# Runs both verifiers:
#   1. og_audit.verify_chain()   inside the database, as openguard_verifier
#   2. verify_ledger.py          independently, over a CSV export, with anchors
# Exits non-zero if either reports a finding. Schedule it, and route a non-zero
# exit to an alert that cannot be suppressed by the database operator.

set -euo pipefail
AUDIT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/pg_env.sh
source "$AUDIT/../lib/pg_env.sh"

PYTHON="${PYTHON:-python3}"
export_file="$(mktemp "${TMPDIR:-/tmp}/openguard-ledger.XXXXXX")"
trap 'rm -f "$export_file"' EXIT

status=0

db_findings="$("${PSQL[@]}" -tA -F ' ' \
  -c "SET ROLE openguard_verifier" \
  -c "SELECT seq, finding FROM og_audit.verify_chain()")"
if [[ -n "$db_findings" ]]; then
  echo "verify_chain: FAIL"
  echo "$db_findings" | sed 's/^/  /'
  status=1
else
  echo "verify_chain: PASS"
fi

"$AUDIT/export_ledger.sh" > "$export_file"
"$PYTHON" "$AUDIT/verify_ledger.py" "$export_file" "$@" || status=1

exit "$status"
