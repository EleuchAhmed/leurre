#!/usr/bin/env python3
"""SessionStart hook: give Claude a short orientation for the Leurre repo.

Adds, as additional context:
  * the current branch and the number of uncommitted files;
  * the next milestone of docs/ROADMAP_V0.md that still has unchecked items;
  * a warning if the Go toolchain is not on PATH.

Stdlib only, fast, and silent on any error: it must never get in the way.
"""
import json
import os
import re
import shutil
import subprocess
import sys

PROJECT_DIR = os.environ.get("CLAUDE_PROJECT_DIR", os.getcwd())
ROADMAP = os.path.join(PROJECT_DIR, "docs", "ROADMAP_V0.md")
MILESTONE = re.compile(r"^## (M\d+\b.*)$", re.M)


def git(*args):
    try:
        r = subprocess.run(["git", "-C", PROJECT_DIR, *args], capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def next_milestone(text):
    """Title of the first milestone section that still has an unchecked `- [ ]` item."""
    heads = list(MILESTONE.finditer(text))
    for i, h in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        body = text[h.end():end]
        body = re.split(r"^## ", body, maxsplit=1, flags=re.M)[0]
        if re.search(r"^\s*- \[ \]", body, re.M):
            todo = len(re.findall(r"^\s*- \[ \]", body, re.M))
            done = len(re.findall(r"^\s*- \[[xX]\]", body, re.M))
            return f"{h.group(1).strip()} ({done}/{done + todo} items done)"
    return None


def main():
    lines = []
    branch = git("branch", "--show-current")
    status = git("status", "--porcelain")
    if branch is not None:
        dirty = len([l for l in (status or "").splitlines() if l.strip()])
        lines.append(f"Git: branch `{branch.strip() or '(detached)'}`, {dirty} uncommitted file(s).")
    try:
        with open(ROADMAP, encoding="utf-8") as f:
            nxt = next_milestone(f.read(256 * 1024))
        lines.append(f"Next v0 milestone (docs/ROADMAP_V0.md): {nxt}. Use /implement to work on it."
                     if nxt else "All milestones in docs/ROADMAP_V0.md are checked.")
    except OSError:
        pass
    if shutil.which("go") is None and not os.access(os.path.expanduser("~/.local/go/bin/go"), os.X_OK):
        lines.append("Warning: Go toolchain not found; run scripts/setup-dev.sh (D22).")
    if not lines:
        return
    json.dump(
        {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "Leurre session context:\n- " + "\n- ".join(lines)}},
        sys.stdout,
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:  # never break a session start
        pass
