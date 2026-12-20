#!/usr/bin/env python3
"""PreToolUse guard for Bash commands in the Leurre repo.

Denies, with a reason Claude can act on:
  * `go get` / `go mod edit -require` of a module that is not in the
    "List of allowed dependencies" table of docs/DECISIONS.md (rule 9);
  * piping a download into a shell (`curl ... | sh`), which D17 forbids;
  * commands that touch the developer's real secret stores (~/.ssh, ~/.aws,
    ...), dogfooding rule 1: real secrets never enter the session;
  * `git commit` when the staged content (or, with -a, the modified tracked
    files) contains something that looks like a real credential
    (scripts/check-secrets.sh, rule 1).

Anything else is left to the normal permission flow (no output, exit 0).
"""
import json
import os
import re
import shlex
import subprocess
import sys

PROJECT_DIR = os.environ.get("CLAUDE_PROJECT_DIR", os.getcwd())
DECISIONS = os.path.join(PROJECT_DIR, "docs", "DECISIONS.md")
CHECK_SECRETS = os.path.join(PROJECT_DIR, "scripts", "check-secrets.sh")

PIPE_TO_SHELL = re.compile(
    r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+(-\S+\s+)*)?(env\s+\S+\s+)*(ba|z|da|k)?sh\b"
)
SECRET_PATHS = re.compile(
    r"(~|\$HOME|\$\{HOME\}|/home/[^/\s'\"]+|/root)/"
    r"\.(ssh|aws|gnupg|netrc|kube|docker/config\.json|config/gcloud|config/gh|password-store)\b"
)
DOTENV = re.compile(r"(^|[\s/'\"=<])\.env(\.(?!example\b|sample\b|template\b)[\w.-]+)?(?=$|[\s'\";|&>)])")


def allowed_modules():
    try:
        text = open(DECISIONS, encoding="utf-8").read()
    except OSError:
        return None
    m = re.search(r"^## List of allowed dependencies.*?$(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not m:
        return None
    mods = set()
    for line in m.group(1).splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 2:
            mods.update(re.findall(r"`([^`]+)`", cells[1]))
    return mods


def is_allowed(path, mods):
    path = path.split("@", 1)[0]
    if path in ("", ".", "./...", "all") or path.startswith(("./", "../")):
        return True
    return any(path == m or path.startswith(m + "/") for m in mods)


def requested_modules(command):
    """Yield module paths requested by `go get` or `go mod edit -require`."""
    for segment in re.split(r"&&|\|\||;|\|", command):
        try:
            words = shlex.split(segment)
        except ValueError:
            words = segment.split()
        for i in range(len(words) - 1):
            if words[i] != "go":
                continue
            if words[i + 1] == "get":
                for w in words[i + 2:]:
                    if not w.startswith("-"):
                        yield w
            elif words[i + 1:i + 3] == ["mod", "edit"]:
                for w in words[i + 3:]:
                    if w.startswith("-require="):
                        yield w.split("=", 1)[1]
                    elif w.startswith("-droprequire"):
                        continue


def commit_flags(command):
    """Return None if the command does not run `git commit`, else its arguments."""
    for segment in re.split(r"&&|\|\||;|\|", command):
        try:
            words = shlex.split(segment)
        except ValueError:
            words = segment.split()
        for i in range(len(words) - 1):
            if words[i] != "git":
                continue
            # skip global options such as `git -C dir commit`
            j = i + 1
            while j < len(words) and words[j].startswith("-"):
                j += 2 if words[j] in ("-C", "-c") else 1
            if j < len(words) and words[j] == "commit":
                return words[j + 1:]
    return None


# Short options of `git commit` that take a value: the rest of a cluster is that value.
_COMMIT_VALUE_OPTS = set("mFcCtS")


def commits_all(args):
    """True if the `git commit` arguments include -a/--all (also in a cluster like -am)."""
    for a in args:
        if a == "--":
            break
        if a in ("-a", "--all"):
            return True
        if a.startswith("-") and not a.startswith("--"):
            for ch in a[1:]:
                if ch == "a":
                    return True
                if ch in _COMMIT_VALUE_OPTS:
                    break
    return False


def secrets_in_commit(args):
    """Run check-secrets on what the commit would record; return its findings or ''."""
    if not os.access(CHECK_SECRETS, os.X_OK):
        return ""
    outputs = []
    runs = [[CHECK_SECRETS, "--staged"]]
    if commits_all(args):
        tracked = subprocess.run(["git", "-C", PROJECT_DIR, "diff", "--name-only", "-z"],
                                 capture_output=True, text=True, timeout=10).stdout
        files = [os.path.join(PROJECT_DIR, f) for f in tracked.split("\0") if f]
        if files:
            runs.append([CHECK_SECRETS, *files])
    for cmd in runs:
        try:
            r = subprocess.run(cmd, cwd=PROJECT_DIR, capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode != 0:
            outputs.append(r.stderr.strip())
    return "\n".join(o for o in outputs if o)


def deny(reason):
    json.dump(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        },
        sys.stdout,
    )
    sys.exit(0)


def main():
    try:
        data = json.load(sys.stdin)
    except json.JSONDecodeError:
        return
    if data.get("tool_name") != "Bash":
        return
    command = (data.get("tool_input") or {}).get("command", "")
    if not command:
        return

    if PIPE_TO_SHELL.search(command):
        deny("Leurre rule (D17): never pipe a download into a shell. Download the file, "
             "verify its checksum or signature, read it, then run it.")

    if SECRET_PATHS.search(command):
        deny("Leurre rule 1: this command touches a real secret store of the developer "
             "(~/.ssh, ~/.aws, ~/.gnupg, ...). Use fake trap fixtures under testdata/ or t.TempDir() instead.")

    if DOTENV.search(command):
        deny("Leurre rule 1: .env files may hold real secrets and must not be read or written "
             "from the session. Use a fixture under testdata/ marked `leurre:fake-secret`.")

    args = commit_flags(command)
    if args is not None:
        findings = secrets_in_commit(args)
        if findings:
            deny("Leurre rule 1: the commit would record something that looks like a real credential:\n"
                 + findings[:2000]
                 + "\nIf it is a fake fixture, add `leurre:fake-secret` on the line; if it might be real, "
                 "unstage and remove it and tell the user.")

    mods = allowed_modules()
    if mods is None:
        return
    bad = sorted({m for m in requested_modules(command) if not is_allowed(m, mods)})
    if bad:
        deny("Leurre rule 9: " + ", ".join(bad) + " is not in the allowed dependency list "
             "(docs/DECISIONS.md). Use the standard library or an allowed module, or propose "
             "a new decision entry with the /new-decision skill and ask the user first.")


if __name__ == "__main__":
    main()
