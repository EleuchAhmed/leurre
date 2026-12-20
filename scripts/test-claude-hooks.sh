#!/usr/bin/env bash
# Unit tests for the Claude Code hooks in .claude/hooks/ (stdlib unittest).
# The hooks enforce rules 1 and 9 and D17 during development, so they are
# tested like product code. Run by scripts/check.sh and CI.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"
exec python3 -m unittest discover -s .claude/hooks/tests -t .claude/hooks/tests "$@"
