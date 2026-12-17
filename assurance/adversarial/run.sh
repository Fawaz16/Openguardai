#!/usr/bin/env bash
# Adversarial evaluation harness: prompt injection, under-triage, drift.
#
#   assurance/adversarial/run.sh [PACK_DIR ...]
#
# One throwaway cluster (Unix socket only, synthetic data, no network: the
# Claude backend talks to a local fake). Then:
#   injection     Domain Pack #1's matcher and console under attack     (injection/)
#   under-triage  every pack: FastTrack, the four cookbook skeletons and  (undertriage/)
#                 any PACK_DIR given
#   drift         real ledgers, exported and replayed by drift.py         (drift/)
# Finally every case in cases.json must have run and held, and no case may run
# that is not catalogued (each maps to RSK and GRD ids in doc 02).
#
# Environment: PG_BIN, OG_KEEP=1, OG_ADV_PORT (default 54350).

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/cluster.sh
source "$HERE/../lib/cluster.sh"
FT="$REPO/packs/openguard-fasttrack-flow"

og_cluster_start adversarial "${OG_ADV_PORT:-54350}"
export ADV_CASE_LOG="$WORK/cases.log" ADV_WORK="$WORK"
: >"$ADV_CASE_LOG"
og_core_template og_tmpl
failed=0

section() { printf '\n== %s\n' "$1"; }
result() {  # name status log
  if [[ "$2" -eq 0 ]]; then
    printf '  ok    %s\n' "$1"
  else
    failed=$((failed + 1))
    printf '  FAIL  %s\n' "$1"
    grep -E 'FAIL|Error|error|Traceback|assert' "$3" | head -8 | sed 's/^/          /'
  fi
}

# --- injection --------------------------------------------------------------
section "prompt injection (RSK-04) · Domain Pack #1 matcher, Claude backend via a local fake"
"$PG_BIN/createdb" -T og_tmpl adv_injection
og_load_pack adv_injection "$FT/pack.sql" "$WORK/pack-injection.out"
"${PSQL[@]}" -d adv_injection -c "CREATE ROLE adv_console LOGIN IN ROLE openguard_app;
                                  CREATE ROLE adv_matcher LOGIN IN ROLE openguard_guidance;" >/dev/null
FT_TEST_KEY_ID=kadv
FT_TEST_KEY_HEX="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export FT_TEST_KEY_ID FT_TEST_KEY_HEX
"${PSQL[@]}" -d adv_injection -v kid="$FT_TEST_KEY_ID" -v hex="$FT_TEST_KEY_HEX" -f - >/dev/null <<'SQL'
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
status=0
PGDATABASE=adv_injection PGUSER=adv_console FT_MATCHER_PGUSER=adv_matcher \
  python3 "$HERE/injection/test_injection.py" >"$WORK/injection.log" 2>&1 || status=$?
result "injection: $(sed -nE 's/^Ran ([0-9]+) tests?.*/\1 tests/p' "$WORK/injection.log")" "$status" "$WORK/injection.log"

# --- under-triage -----------------------------------------------------------
section "under-triage (RSK-01) · every pack"
i=0
for pack in "$FT" "$ASSURANCE"/cookbook/skeletons/*/ "$@"; do
  i=$((i + 1))
  db="adv_ut_$i"
  "$PG_BIN/createdb" -T og_tmpl "$db"
  pack_sql="$(python3 "$ASSURANCE/conformance/corpus.py" manifest "$pack" | sed -n 2p)"
  og_load_pack "$db" "$pack_sql" "$WORK/pack-ut-$i.out"
  status=0
  PGDATABASE="$db" python3 "$HERE/undertriage/undertriage.py" "$pack" >"$WORK/ut-$i.log" 2>&1 || status=$?
  result "under-triage: $(basename "$pack")" "$status" "$WORK/ut-$i.log"
done

# --- drift ------------------------------------------------------------------
section "drift (doc 02 §4.3) · rule set, library and model, from the ledger"
"$PG_BIN/createdb" -T og_tmpl adv_drift
og_load_pack adv_drift "$FT/pack.sql" "$WORK/pack-drift.out"
# A ledger written before Core migration 014, for the retrospective stale-clearance case.
cp -R "$CORE" "$WORK/core-legacy"
rm "$WORK/core-legacy/migrations/014_clearance_currency.sql"
"$PG_BIN/createdb" adv_legacy
PGDATABASE=adv_legacy "$WORK/core-legacy/migrate.sh" >"$WORK/migrate-legacy.out" 2>&1
og_load_pack adv_legacy "$FT/pack.sql" "$WORK/pack-legacy.out"
status=0
ADV_DRIFT_DB=adv_drift ADV_LEGACY_DB=adv_legacy python3 "$HERE/drift/test_drift.py" >"$WORK/drift.log" 2>&1 || status=$?
result "drift: $(sed -nE 's/^Ran ([0-9]+) tests?.*/\1 tests/p' "$WORK/drift.log")" "$status" "$WORK/drift.log"

# --- reconcile with the catalogue -------------------------------------------
section "case catalogue"
status=0
python3 - "$HERE/cases.json" "$ADV_CASE_LOG" >"$WORK/reconcile.log" 2>&1 <<'PY' || status=$?
import json, re, sys
cases = {c["id"]: c for c in json.load(open(sys.argv[1]))["cases"]}
ran = {}
for line in open(sys.argv[2]):
    m = re.match(r"CASE (\S+) PASS (.*)", line)
    if m:
        ran.setdefault(m.group(1), []).append(m.group(2))
bad = False
for cid in sorted(set(ran) - set(cases)):
    print("FAIL  %s ran but is not in cases.json" % cid); bad = True
for cid in sorted(set(cases) - set(ran)):
    print("FAIL  %s is catalogued but did not run and hold" % cid); bad = True
for cid, c in sorted(cases.items()):
    if not c["hazards"] or not c["guardrails"]:
        print("FAIL  %s maps to no hazard or guardrail" % cid); bad = True
by_rsk = {}
for c in cases.values():
    for h in c["hazards"]:
        by_rsk.setdefault(h, 0)
        by_rsk[h] += 1
print("cases: %d catalogued, %d held; by hazard: %s" % (len(cases), len(set(ran) & set(cases)),
      ", ".join("%s %d" % kv for kv in sorted(by_rsk.items()))))
sys.exit(1 if bad else 0)
PY
cat "$WORK/reconcile.log" | sed 's/^/  /'
[[ "$status" -eq 0 ]] || failed=$((failed + 1))

echo
if [[ "$failed" -eq 0 ]]; then
  echo "PASSED  adversarial harness: $(sort -u <(cut -d' ' -f2 "$ADV_CASE_LOG") | wc -l | tr -d ' ') cases held"
else
  echo "FAILED  adversarial harness: $failed part(s) failed"
  exit 1
fi
