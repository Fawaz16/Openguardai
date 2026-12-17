#!/usr/bin/env bash
# Evidence bundle for a safety case: every suite, at one commit, with checksums.
#
#   assurance/safety-case/evidence.sh OUTDIR
#
# Writes OUTDIR/<UTC timestamp>-<short commit>/ with each suite's full log,
# SUMMARY.md and SHA256SUMS. Refuses a working tree with uncommitted changes
# (OG_EVIDENCE_ALLOW_DIRTY=1 overrides it, and the summary then says DIRTY:
# such a bundle cannot be cited in a safety case). Exits non-zero if any suite
# failed. The bundle is still written, because a failure is evidence too.
#
# Environment: PG_BIN.

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
# shellcheck source=../../core/lib/pg_env.sh
source "$REPO/core/lib/pg_env.sh"

[[ $# -eq 1 ]] || { echo "usage: $0 OUTDIR" >&2; exit 2; }

cd "$REPO"
commit="$(git rev-parse HEAD)"
tree="clean"
if [[ -n "$(git status --porcelain)" ]]; then
  if [[ "${OG_EVIDENCE_ALLOW_DIRTY:-0}" != "1" ]]; then
    echo "refusing: the working tree has uncommitted changes, so the bundle would not match any commit" >&2
    echo "(commit first, or set OG_EVIDENCE_ALLOW_DIRTY=1 for a bundle that cannot be cited)" >&2
    exit 2
  fi
  tree="DIRTY"
fi

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$1"
OUT="$(cd "$1" && pwd)/$stamp-${commit:0:12}"
mkdir "$OUT"

suites=(
  "core|bash core/tests/run.sh"
  "conformance|bash assurance/conformance/run.sh packs/openguard-fasttrack-flow assurance/cookbook/skeletons/finance assurance/cookbook/skeletons/legal assurance/cookbook/skeletons/logistics assurance/cookbook/skeletons/property"
  "mutation|bash assurance/mutation/run.sh"
  "adversarial|bash assurance/adversarial/run.sh"
  "pack1-conformance|bash packs/openguard-fasttrack-flow/conformance/run.sh"
  "pack1-tests|bash packs/openguard-fasttrack-flow/tests/run.sh"
)

failed=0
rows=""
for s in "${suites[@]}"; do
  name="${s%%|*}"
  cmd="${s#*|}"
  echo "running $name ..." >&2
  status=0
  # Word splitting of cmd is intended: every entry above is a fixed command line.
  # shellcheck disable=SC2086
  $cmd >"$OUT/$name.log" 2>&1 || status=$?
  verdict="PASSED"
  [[ "$status" -eq 0 ]] || { verdict="FAILED (exit $status)"; failed=$((failed + 1)); }
  last="$(grep -E '^(PASSED|FAILED)  ' "$OUT/$name.log" | tail -1 | sed -E 's/^(PASSED|FAILED)  //')"
  rows+="| $name | \`$cmd\` | $verdict | ${last:-see log} |"$'\n'
done

{
  echo "# Evidence bundle $stamp"
  echo
  echo "| | |"
  echo "|---|---|"
  echo "| Commit | \`$commit\` |"
  echo "| Working tree | $tree |"
  echo "| Generated (UTC) | $stamp |"
  echo "| PostgreSQL | $("$PG_BIN/postgres" --version) |"
  echo "| Python | $(python3 --version 2>&1) |"
  echo "| Host | $(uname -sm) |"
  echo "| Result | $([[ "$failed" -eq 0 ]] && echo "all suites PASSED" || echo "**$failed suite(s) FAILED**") |"
  echo
  echo "| Suite | Command | Verdict | Summary line |"
  echo "|---|---|---|---|"
  printf '%s' "$rows"
  echo
  echo "Adversarial case catalogue at this commit: assurance/adversarial/cases.json,"
  echo "SHA-256 $(shasum -a 256 assurance/adversarial/cases.json | cut -d' ' -f1)."
  echo "What each suite proves: assurance/safety-case/EVIDENCE_MAP.md."
} >"$OUT/SUMMARY.md"

(cd "$OUT" && shasum -a 256 ./*.log SUMMARY.md >SHA256SUMS)

echo "$OUT"
echo "SUMMARY.md sha256 $(shasum -a 256 "$OUT/SUMMARY.md" | cut -d' ' -f1)"
[[ "$failed" -eq 0 ]] || { echo "FAILED  $failed suite(s); see $OUT" >&2; exit 1; }
