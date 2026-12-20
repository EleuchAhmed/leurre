#!/usr/bin/env python3
"""PostToolUse hook: scan every file Claude writes or edits for real-looking secrets.

Runs scripts/check-secrets.sh (the single source of truth for the patterns) on
the edited file. If it finds something, Claude is told to fix it right away:
add the `leurre:fake-secret` marker to a fake fixture, or remove a value that
might be real (rule 1). The findings name file:line only, never the value.

Files outside the project are ignored.
"""
import json
import os
import subprocess
import sys

PROJECT_DIR = os.environ.get("CLAUDE_PROJECT_DIR", os.getcwd())
CHECK_SECRETS = os.path.join(PROJECT_DIR, "scripts", "check-secrets.sh")


def main():
    try:
        data = json.load(sys.stdin)
    except json.JSONDecodeError:
        return
    path = (data.get("tool_input") or {}).get("file_path", "")
    if not path or not os.path.isfile(path) or not os.access(CHECK_SECRETS, os.X_OK):
        return
    root = os.path.realpath(PROJECT_DIR)
    real = os.path.realpath(path)
    if os.path.commonpath([root, real]) != root:
        return
    try:
        result = subprocess.run(
            [CHECK_SECRETS, os.path.relpath(real, root)],
            cwd=root, capture_output=True, text=True, timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired):
        return
    if result.returncode != 0:
        json.dump(
            {
                "decision": "block",
                "reason": "Leurre rule 1: the file you just wrote contains something that looks like a "
                "real credential:\n" + result.stderr.strip()[:2000] + "\nIf it is a fake fixture, add "
                "`leurre:fake-secret` on that line. If it might be real, remove it now and tell the user.",
            },
            sys.stdout,
        )


if __name__ == "__main__":
    main()
