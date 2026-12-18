#!/usr/bin/env bash
# Runs every Fuzz* target in the module, one at a time
# (`go test -fuzz` accepts a single target in a single package per run).
#
# Usage: scripts/fuzz.sh [package-pattern]     default: ./...
#   FUZZTIME=30s  duration per target (default 30s)
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"

pattern="${1:-./...}"
fuzztime="${FUZZTIME:-30s}"
count=0
failed=0

while read -r pkg; do
  while read -r target; do
    [[ "$target" == Fuzz* ]] || continue
    count=$((count + 1))
    echo "==> $pkg $target ($fuzztime)"
    if ! go test -run='^$' -fuzz="^${target}\$" -fuzztime="$fuzztime" "$pkg"; then
      failed=$((failed + 1))
    fi
  done < <(go test -list '^Fuzz' "$pkg" 2>/dev/null)
done < <(go list "$pattern")

if [[ $count -eq 0 ]]; then
  echo "fuzz: no Fuzz targets found (every parser must have one: see .claude/rules/parsers.md)"
  exit 0
fi
if [[ $failed -ne 0 ]]; then
  echo "fuzz: $failed of $count targets failed (crashers are saved under testdata/fuzz/)" >&2
  exit 1
fi
echo "fuzz: OK ($count targets)"
