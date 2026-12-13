#!/usr/bin/env bash
# Print the current chain head as one JSON line: the anchor to publish.
#
#   core/audit/anchor.sh >> anchors.jsonl
#
# §3.2(b) requires the head hash to be published at a fixed interval to an
# independent store OUTSIDE the operator's unilateral control. Appending to a
# local file is NOT that: a deployment must ship this line somewhere the
# operator cannot rewrite (a regulator or commissioner endpoint, a third-party
# timestamping service, a write-once bucket under another organisation's
# control). Without that, an actor who can rewrite the whole chain from genesis
# can produce an internally consistent forgery.

set -euo pipefail
AUDIT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/pg_env.sh
source "$AUDIT/../lib/pg_env.sh"

"${PSQL[@]}" -tA \
  -c "SET ROLE openguard_verifier" \
  -c "SELECT json_build_object(
        'event_sequence', event_sequence,
        'entry_hash',     entry_hash,
        'anchored_at',    to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'))
      FROM og_audit.ledger_head"
