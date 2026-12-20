#!/usr/bin/env bash
# Rule 1: never a real secret value in a log, an error, the database, a report
# or a test. This scans the repository for things that look like real
# credentials. Fake trap values used in fixtures must carry the marker
# `leurre:fake-secret` on the same line (in a comment or a YAML/JSON field).
#
# Usage: scripts/check-secrets.sh [paths...]   (default: all tracked + untracked, non-ignored files)
#        scripts/check-secrets.sh --staged     scan the staged (index) version of staged files
set -euo pipefail
cd "$(dirname "$0")/.."

MARKER='leurre:fake-secret'
SELF='scripts/check-secrets.sh'

patterns=(
  '-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY-----'   # PEM private keys (RSA, EC, OPENSSH, ...)
  '(AKIA|ASIA)[0-9A-Z]{16}'                     # AWS access key IDs
  'gh[pousr]_[A-Za-z0-9]{36,}'                  # GitHub tokens
  'github_pat_[A-Za-z0-9_]{40,}'                # GitHub fine-grained PATs
  'sk-ant-[A-Za-z0-9_-]{20,}'                   # Anthropic API keys
  'sk-(proj-)?[A-Za-z0-9_-]{40,}'               # OpenAI API keys
  'xox[abposr]-[A-Za-z0-9-]{10,}'               # Slack tokens
  'AIza[0-9A-Za-z_-]{35}'                       # Google API keys
  'glpat-[A-Za-z0-9_-]{20,}'                    # GitLab PATs
)
regex="$(IFS='|'; echo "${patterns[*]}")"

report() {
  printf 'check-secrets: possible real secret at %s:%s (add `%s` on the line if it is a fake trap fixture)\n' \
    "$1" "$2" "$MARKER" >&2
}

if [[ "${1:-}" == "--staged" ]]; then
  found=0
  count=0
  while IFS= read -r -d '' f; do
    [[ "$f" == "$SELF" ]] && continue
    count=$((count + 1))
    # Scan the blob that will be committed, not the working-tree file.
    while IFS=: read -r line _; do
      report "$f" "$line"
      found=1
    done < <(git show ":$f" 2>/dev/null | grep -nIE -e "$regex" | grep -vF "$MARKER" || true)
  done < <(git diff --cached --name-only --diff-filter=ACMR -z)
  [[ $found -ne 0 ]] && exit 1
  echo "check-secrets: OK ($count staged files scanned)"
  exit 0
fi

[[ "${1:-}" == "--" ]] && shift
if [[ $# -gt 0 ]]; then
  files=("$@")
elif git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  mapfile -t files < <(git ls-files --cached --others --exclude-standard)
else
  mapfile -t files < <(find . -type f -not -path './.git/*' | sed 's|^\./||')
fi

found=0
for f in "${files[@]}"; do
  [[ "$f" == "$SELF" || ! -f "$f" ]] && continue
  # -I skips binary files; print file:line only, never the matched value.
  while IFS=: read -r path line _; do
    report "$path" "$line"
    found=1
  done < <(grep -nIHE -e "$regex" -- "$f" | grep -vF "$MARKER" || true)
done

if [[ $found -ne 0 ]]; then
  exit 1
fi
echo "check-secrets: OK (${#files[@]} files scanned)"
