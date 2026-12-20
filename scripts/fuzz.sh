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

# Collect first, so a package that does not compile fails the run instead of
# silently contributing no targets.
pkgs="$(go list "$pattern")"
while read -r pkg; do
  if ! targets="$(go test -list '^Fuzz' "$pkg" 2>&1)"; then
    printf 'fuzz: cannot list targets of %s:\n%s\n' "$pkg" "$targets" >&2
    failed=$((failed + 1))
    continue
  fi
  while read -r target; do
    [[ "$target" == Fuzz* ]] || continue
    count=$((count + 1))
    echo "==> $pkg $target ($fuzztime)"
    # Minimizing one input may take 60s by default, which eats the whole run.
    if ! go test -run='^$' -fuzz="^${target}\$" -fuzztime="$fuzztime" -fuzzminimizetime=10x "$pkg" </dev/null; then
      failed=$((failed + 1))
    fi
  done <<<"$targets"
done <<<"$pkgs"

if [[ $failed -ne 0 ]]; then
  echo "fuzz: $failed package(s) or target(s) failed, $count run (crashers are saved under testdata/fuzz/)" >&2
  exit 1
fi
if [[ $count -eq 0 ]]; then
  echo "fuzz: no Fuzz targets found (every parser must have one: see .claude/rules/parsers.md)"
  exit 0
fi
echo "fuzz: OK ($count targets)"
