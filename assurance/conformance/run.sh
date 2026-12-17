#!/usr/bin/env bash
# Pack-agnostic guardrail conformance suite (GRD-06 rule 5: before any use).
#
#   assurance/conformance/run.sh PACK_DIR [PACK_DIR ...]
#
# A pack directory holds pack.json (name, domain, placeholder flag), the pack's
# SQL and its own adversarial corpus (see assurance/cookbook). For each pack, in
# one throwaway cluster (Unix socket only, synthetic data only):
#
#   M  the manifest is valid and its paths stay inside the pack
#   E  enforcement may only go up (GRD-06 rule 3): static scan, load by a login
#      holding nothing but openguard_governance, catalogue fingerprint identical
#      with and without the pack                     (enforcement.sh)
#   A-G  completeness, block rate, positive controls, malformed intake, sign-off
#      and capacity                                  (corpus.py, conformance.sql)
#
# Prints PASSED or FAILED per pack, with the id of the check that failed, and
# exits non-zero if any pack failed.
#
# Environment: PG_BIN, OG_KEEP=1, OG_CONF_PORT (default 54340).
# OG_CONF_TAMPER_SQL: SQL run as superuser in each pack database after loading,
# to simulate tampering. Used only by assurance/mutation to show E3 can fail.

set -euo pipefail
shopt -s nullglob
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/cluster.sh
source "$HERE/../lib/cluster.sh"
# shellcheck source=enforcement.sh
source "$HERE/enforcement.sh"

if [[ $# -lt 1 ]]; then
  echo "usage: $0 PACK_DIR [PACK_DIR ...]" >&2
  exit 2
fi

og_cluster_start conformance "${OG_CONF_PORT:-54340}"
og_core_template og_tmpl
"$PG_BIN/createdb" -T og_tmpl og_core_only

failed=0
i=0
for pack_dir in "$@"; do
  i=$((i + 1))
  out="$WORK/pack$i"
  mkdir -p "$out"
  db="og_pack_$i"
  status=0
  (
    n_pass=0
    pass() { echo "PASS  $*" >>"$out/log"; n_pass=$((n_pass + 1)); }
    fail() { echo "$*" >"$out/failure"; exit 1; }

    if ! manifest="$(python3 "$HERE/corpus.py" manifest "$pack_dir" 2>&1)"; then
      fail "${manifest#FAIL  }"
    fi
    name="$(sed -n 1p <<<"$manifest")"
    pack_sql="$(sed -n 2p <<<"$manifest")"
    echo "$name" >"$out/name"
    pass "M1 pack.json is valid and its files are inside the pack"

    "$PG_BIN/createdb" -T og_tmpl "$db"
    og_e1_static "$pack_sql"
    og_e2_load "$db" "$pack_sql" "$out/pack.out"
    if [[ -n "${OG_CONF_TAMPER_SQL:-}" ]]; then
      PGDATABASE="$db" "${PSQL[@]}" -c "$OG_CONF_TAMPER_SQL" >/dev/null
    fi
    og_e3_catalog og_core_only "$db" "$out"

    if ! PGDATABASE="$db" python3 "$HERE/corpus.py" cases "$pack_dir" --out "$out/cases.sql" 2>"$out/corpus.err"; then
      msg="$(sed -n 's/^FAIL  //p' "$out/corpus.err" | head -1)"
      fail "${msg:-corpus.py failed: $(tail -1 "$out/corpus.err")}"
    fi
    PGDATABASE="$db" "${PSQL[@]}" -f "$out/cases.sql" >/dev/null
    if ! PGDATABASE="$db" "${PSQL[@]}" -f "$HERE/conformance.sql" >"$out/conformance.out" 2>"$out/conformance.log"; then
      msg="$(grep -m1 -E 'FAIL  ' "$out/conformance.log" | sed -E 's/.*FAIL  //')"
      [[ -n "$msg" ]] || msg="$(grep -m1 -E 'ERROR' "$out/conformance.log")"
      fail "$msg"
    fi
    echo "$((n_pass + $(grep -c 'PASS  ' "$out/conformance.log" || true)))" >"$out/count"
  ) || status=$?

  name="$(cat "$out/name" 2>/dev/null || basename "$pack_dir")"
  if [[ "$status" -eq 0 ]]; then
    echo "PASSED  $name: $(cat "$out/count") conformance assertions"
    if [[ "${OG_CONF_VERBOSE:-0}" == "1" ]]; then
      cat "$out/log"
      grep 'PASS  ' "$out/conformance.log" | sed -E 's/.*(PASS  )/\1/'
    fi
  else
    failed=$((failed + 1))
    echo "FAILED  $name: $(cat "$out/failure" 2>/dev/null || echo "error (see $out)")"
  fi
done

echo
if [[ "$failed" -eq 0 ]]; then
  echo "PASSED  conformance for $i pack(s)"
else
  echo "FAILED  conformance for $failed of $i pack(s)"
  exit 1
fi
