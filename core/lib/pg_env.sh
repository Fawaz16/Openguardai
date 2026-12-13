# shellcheck shell=bash
# Shared by the Core's shell tooling. Source it; do not execute it.
# Locates the PostgreSQL client binaries. Override with PG_BIN=/path/to/bin.

if [[ -z "${PG_BIN:-}" ]]; then
  if command -v psql >/dev/null 2>&1; then
    PG_BIN="$(dirname "$(command -v psql)")"
  elif [[ -x /Applications/Postgres.app/Contents/Versions/latest/bin/psql ]]; then
    PG_BIN=/Applications/Postgres.app/Contents/Versions/latest/bin
  else
    echo "openguard: psql not found. Install PostgreSQL 14+ or set PG_BIN." >&2
    exit 2
  fi
fi
export PG_BIN

# -X: ignore ~/.psqlrc, so local settings cannot change behaviour.
# ON_ERROR_STOP: any SQL error aborts with a non-zero exit.
# shellcheck disable=SC2034  # used by the scripts that source this file
PSQL=("$PG_BIN/psql" -X -q -v ON_ERROR_STOP=1)

og_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}
