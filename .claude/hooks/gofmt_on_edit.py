#!/usr/bin/env python3
"""PostToolUse hook: gofmt every Go file Claude writes or edits.

* formats the file in place (gofmt -w);
* if gofmt fails (syntax error), feeds the error back to Claude so it fixes
  the file before moving on.
"""
import json
import os
import shutil
import subprocess
import sys


def gofmt_binary():
    for candidate in (
        shutil.which("gofmt"),
        os.path.expanduser("~/.local/go/bin/gofmt"),
        "/usr/local/go/bin/gofmt",
    ):
        if candidate and os.access(candidate, os.X_OK):
            return candidate
    return None


def main():
    try:
        data = json.load(sys.stdin)
    except json.JSONDecodeError:
        return
    path = (data.get("tool_input") or {}).get("file_path", "")
    if not path.endswith(".go") or not os.path.isfile(path):
        return
    gofmt = gofmt_binary()
    if gofmt is None:
        return
    result = subprocess.run([gofmt, "-l", "-w", path], capture_output=True, text=True, timeout=20)
    if result.returncode != 0:
        json.dump(
            {
                "decision": "block",
                "reason": f"gofmt failed on {path}; fix the syntax error:\n{result.stderr.strip()[:2000]}",
            },
            sys.stdout,
        )


if __name__ == "__main__":
    main()
