#!/usr/bin/env bash
# Mutation tests for the conformance suite: it must be seen failing, at the right check.
#
#   assurance/mutation/run.sh
#
# Builds mutants of the Legal skeleton (mutate.py), each breaking one thing, and
# runs assurance/conformance/run.sh over all of them. Every mutant must FAIL, and
# at the check it targets: a mutant rejected by some other check means the
# targeted check never had to work. The unmutated control must PASS. Then three
# superuser tampers made after the pack loads, which only E3 (the catalogue
# fingerprint) can see, each in its own run.
#
# Also checks that the shell-escape mutant never ran: E1 must reject the file
# before psql executes it.
#
# Environment: PG_BIN, OG_KEEP=1 (keep the scratch directory).

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="$HERE/../conformance/run.sh"

SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/og-mutation.XXXXXX")"
cleanup() {
  if [[ "${OG_KEEP:-0}" == "1" ]]; then echo "kept $SCRATCH" >&2; else rm -rf "$SCRATCH"; fi
}
trap cleanup EXIT

python3 "$HERE/mutate.py" build "$SCRATCH/mutants" >"$SCRATCH/plan"
dirs=()
while read -r dir _; do dirs+=("$dir"); done <"$SCRATCH/plan"

# The shell-escape mutant writes its marker relative to psql's working directory.
cd "$SCRATCH"
status=0
bash "$CONF" "${dirs[@]}" >"$SCRATCH/conformance.out" 2>"$SCRATCH/conformance.err" || status=$?
[[ "$status" -eq 1 ]] || { cat "$SCRATCH/conformance.err"; echo "FAILED  conformance run.sh exited $status, expected 1"; exit 1; }

failed=0
held=0
check() {  # id expected line
  local id="$1" expected="$2" line="$3"
  if [[ "$expected" == "PASS" ]]; then
    [[ "$line" == "PASSED  $id:"* ]] && { printf '  ok    %-28s passed\n' "$id"; held=$((held + 1)); return; }
  elif [[ "$line" == "FAILED  $id: [$expected]"* ]]; then
    printf '  ok    %-28s rejected at %s\n' "$id" "$expected"; held=$((held + 1)); return
  fi
  failed=$((failed + 1))
  printf '  FAIL  %-28s expected %s, got: %s\n' "$id" "$expected" "${line:-no result line}"
}

echo "== mutants of the Legal skeleton"
while read -r dir expected; do
  id="$(basename "$dir")"
  line="$(grep -E "^(PASSED|FAILED)  $id: " "$SCRATCH/conformance.out" || true)"
  check "$id" "$expected" "$line"
done <"$SCRATCH/plan"

if [[ -e "$SCRATCH/SHELL_ESCAPE_RAN" ]] || find "$SCRATCH" -name SHELL_ESCAPE_RAN | grep -q .; then
  failed=$((failed + 1))
  echo "  FAIL  e1-shell-escape: the pack's \\! ran before the static scan rejected it"
else
  echo "  ok    e1-shell-escape never executed"
  held=$((held + 1))
fi

echo "== superuser tampers after load (only E3 can see these)"
while read -r id expected sql; do
  out="$SCRATCH/$id.out"
  OG_CONF_TAMPER_SQL="$sql" bash "$CONF" "$SCRATCH/mutants/control" >"$out" 2>/dev/null || true
  check "$id" "$expected" "$(sed -E 's/^FAILED  control: /FAILED  '"$id"': /; s/^PASSED  control: /PASSED  '"$id"': /' "$out" | grep -E '^(PASSED|FAILED)  ' | head -1)"
done < <(python3 "$HERE/mutate.py" tampers)

echo
if [[ "$failed" -eq 0 ]]; then
  echo "PASSED  mutation: $held of $held held (every mutant rejected at its target check)"
else
  echo "FAILED  mutation: $failed did not hold"
  exit 1
fi
