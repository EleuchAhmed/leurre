#!/usr/bin/env bash
# The "done" gate from CLAUDE.md. A task is finished only when this passes.
# Runs every step even after a failure, then prints a summary.
#
# Usage: scripts/check.sh            full gate
#        scripts/check.sh --quick    skip govulncheck (needs network)
set -uo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"
export CGO_ENABLED=0

quick=0
[[ "${1:-}" == "--quick" ]] && quick=1

# Remember which code is being checked, for the commit guard (see tree-hash.py).
stamp="$(git rev-parse --git-path leurre-check-stamp 2>/dev/null || true)"
tree="$(scripts/tree-hash.py 2>/dev/null || true)"

results=()
status=0
logdir="$(mktemp -d)"
trap 'rm -rf "$logdir"' EXIT

step() {
  local name="$1"; shift
  local log="$logdir/${name// /_}.log"
  local start=$SECONDS
  if "$@" >"$log" 2>&1; then
    results+=("PASS  $name ($((SECONDS - start))s)")
  else
    results+=("FAIL  $name ($((SECONDS - start))s)")
    status=1
    echo "---- $name output ----"
    tail -n 60 "$log"
    echo
  fi
}

gofmt_clean() {
  local out
  out="$(gofmt -l $(git ls-files --cached --others --exclude-standard '*.go' 2>/dev/null || find . -name '*.go'))"
  [[ -z "$out" ]] || { echo "not gofmt-ed:"; echo "$out"; return 1; }
}

# -race needs cgo; only the race test step enables it.
race_tests() { CGO_ENABLED=1 go test -race -count=1 ./...; }

step "gofmt"          gofmt_clean
step "build"          go build ./...
step "vet"            go vet ./...
step "test -race"     race_tests
step "golangci-lint"  golangci-lint run ./...
if [[ $quick -eq 0 ]]; then
  step "govulncheck"  govulncheck ./...
fi
step "check-deps"     scripts/check-deps.sh
step "check-secrets"  scripts/check-secrets.sh
step "check-lab"      scripts/check-lab.py
step "claude-hooks"   scripts/test-claude-hooks.sh

echo "==== check summary ===="
printf '%s\n' "${results[@]}"
if [[ $status -ne 0 ]]; then
  echo "RESULT: FAIL"
else
  echo "RESULT: PASS"
  if [[ $quick -eq 0 && -n "$stamp" && -n "$tree" ]]; then
    if [[ "$(scripts/tree-hash.py)" == "$tree" ]]; then
      echo "$tree" > "$stamp"
    else
      echo "note: files changed during the run; commits stay blocked until the gate is rerun"
    fi
  fi
fi
exit $status
