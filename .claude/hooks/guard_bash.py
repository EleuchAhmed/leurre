#!/usr/bin/env python3
"""PreToolUse guard for Bash commands in the Leurre repo.

Denies, with a reason Claude can act on:
  * adding, installing or running a Go module that is not in the "List of
    allowed dependencies" table of docs/DECISIONS.md (rule 9);
  * running a download directly in a shell or interpreter (D17);
  * touching the developer's real secret stores or .env files (rule 1);
  * `git commit` on main, with --no-verify, with content that looks like a real
    credential (rule 1), or with code the full gate has not passed on;
  * force-pushing main. Any other push asks the user.

Anything else is left to the normal permission flow (no output, exit 0).

This is a seat belt against mistakes, not a sandbox: a command can always be
obfuscated, or a script can do what its command line does not show.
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
TREE_HASH = os.path.join(PROJECT_DIR, "scripts", "tree-hash.py")

# ---------------------------------------------------------------- shell parsing

SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
INTERPRETERS = re.compile(r"^(python[\d.]*|perl|ruby|node)$")
DOWNLOADERS = {"curl", "wget"}
KEYWORDS = {"then", "do", "else", "elif", "if", "while", "until", "!", "{", "$"}
WRAPPERS = {"sudo", "env", "time", "timeout", "nohup", "nice", "command", "exec", "xargs", "stdbuf", "builtin"}
WRAPPER_VALUE_OPTS = {"-u", "-g", "-n", "-k", "-s", "-I", "-P", "-L"}
PUNCT = "();<>|&\n"
HEREDOC = re.compile(r"(?<!<)<<-?(?!<)\s*(['\"]?)([A-Za-z_]\w*)\1")


class Cmd:
    """One simple command: its words, and the operator that precedes it."""

    def __init__(self, op, words):
        self.op = op
        while words and (words[0] in KEYWORDS or re.match(r"^\w+=", words[0])):
            words = words[1:]
        while words and os.path.basename(words[0]) in WRAPPERS:
            words = words[1:]
            while words and (words[0].startswith("-") or re.match(r"^(\w+=.*|\d+(\.\d+)?[smhd]?)$", words[0])):
                words = words[2:] if words[0] in WRAPPER_VALUE_OPTS else words[1:]
        self.prog = os.path.basename(words[0]) if words else ""
        self.args = words[1:]


def split_heredocs(command):
    """Return (command without heredoc bodies, [(owner line, body)])."""
    kept, bodies = [], []
    lines = iter(command.split("\n"))
    for line in lines:
        kept.append(line)
        for m in HEREDOC.finditer(line):
            body = []
            for b in lines:
                if b.strip() == m.group(2):
                    break
                body.append(b)
            bodies.append((line, "\n".join(body)))
    return "\n".join(kept), bodies


def tokenize(code):
    lex = shlex.shlex(code, posix=True, punctuation_chars=PUNCT)
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""
    return list(lex)


def parse(command, depth=0):
    """Split a command line into simple commands, including `sh -c` and eval strings."""
    code, bodies = split_heredocs(command.replace("\\\n", " "))
    try:
        tokens = tokenize(code)
    except ValueError:  # often an apostrophe in a comment
        try:
            tokens = tokenize(re.sub(r"(^|\s)#.*$", r"\1", code, flags=re.M))
        except ValueError:
            tokens = re.sub(r"(&&|\|\||[;|&()\n])", r" \1 ", code).replace("\n", ";").split()

    cmds, op, words, skip = [], "", [], False
    for tok in tokens:
        if tok and all(c in PUNCT for c in tok):
            if ("<" in tok or ">" in tok) and "(" not in tok and "\n" not in tok:
                if words and words[-1].isdigit():
                    words.pop()  # file descriptor of a redirection such as 2>&1
                skip = True
                continue
            cmds.append(Cmd(op, words))
            op, words, skip = tok, [], False
        elif skip:
            skip = False  # redirection target
        else:
            words.append(tok)
    cmds.append(Cmd(op, words))
    cmds = [c for c in cmds if c.prog]

    if depth < 3:
        nested = []
        for c in cmds:
            if c.prog == "eval":
                nested.append(" ".join(c.args))
            elif c.prog in SHELLS:
                for i, a in enumerate(c.args[:-1]):
                    if re.match(r"^-[a-z]*c[a-z]*$", a):
                        nested.append(c.args[i + 1])
                        break
        for owner, body in bodies:
            if any(c.prog in SHELLS for c in parse(HEREDOC.sub("", owner), 3)):
                nested.append(body)
        for n in nested:
            cmds += parse(n, depth + 1)
    return cmds


def skip_globals(args, value_opts):
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in value_opts else 1
    return args[i:]


# ------------------------------------------------------------- D17: downloads

SUBST_DOWNLOAD = re.compile(
    r"(?:^|[\s;&|(])(?:\.|source|eval|(?:\S*/)?(?:ba|z|da|k)?sh)\s[^;|&\n]*(?:<\(|\$\(|`)\s*(?:curl|wget)\b", re.M
)


def runs_download(command, cmds):
    if SUBST_DOWNLOAD.search(command):
        return True
    downloading = False
    for c in cmds:
        if c.op not in ("|", "|&"):
            downloading = False
        if c.prog in DOWNLOADERS:
            downloading = True
        elif downloading and c.prog in SHELLS:
            return True
        elif downloading and INTERPRETERS.match(c.prog) and (not c.args or c.args[0] == "-"):
            return True
    return False


# --------------------------------------------------------- rule 1: secret paths

_STORES = (
    r"\.(ssh|aws|gnupg|netrc|kube|password-store|git-credentials|pypirc|npmrc|docker/config\.json|config/gcloud"
    r"|config/gh|local/share/keyrings|claude/\.credentials\.json|codex/auth\.json)\b"
)
_HOME = r"(~[\w.-]*|\$HOME|\$\{HOME\}|/home/[^/\s'\"]+|/root|/mnt/[a-z]/Users/[^/\n]+)"
SECRET_PATHS = re.compile(_HOME + r"[\"']?/" + _STORES)
CD_HOME = re.compile(r"\bcd[ \t]*[\"']?" + _HOME + r"?[\"']?/?[ \t]*(;|&|\n)")
RELATIVE_STORE = re.compile(r"(^|[\s'\"=<])(\./)?" + _STORES)
DOTENV = re.compile(r"(^|[\s/'\"=<])\.env(\.(?!example\b|sample\b|template\b)[\w.-]+)?(?=$|[\s'\";|&>)])")


def secret_scan_text(command, cmds):
    """The text to search for secret paths: everything except literal commit messages.

    A message that merely names a path is harmless; one containing a command
    substitution could read it, so it stays in.
    """
    text = command
    for c in cmds:
        args = git_args(c, "commit")
        for i, a in enumerate(args or []):
            value = None
            if re.match(r"^(-[a-zA-Z]*m|--message)$", a) and i + 1 < len(args):
                value = args[i + 1]
            elif a.startswith("--message="):
                value = a.split("=", 1)[1]
            if value and "$(" not in value and "`" not in value:
                text = text.replace(value, "")
    for owner, body in split_heredocs(command)[1]:
        owners = parse(HEREDOC.sub("", owner))
        if body and len(owners) and git_args(owners[-1], "commit") is not None \
                and "$(" not in body and "`" not in body:
            text = text.replace(body, "")
    return text


# ------------------------------------------------------------ rule 9: modules

# Pinned by scripts/setup-dev.sh (D22): tools, never module dependencies.
DEV_TOOLS = {
    "golang.org/x/tools/gopls",
    "golang.org/x/vuln/cmd/govulncheck",
    "github.com/golangci/golangci-lint/v2/cmd/golangci-lint",
}


def allowed_modules():
    try:
        with open(DECISIONS, encoding="utf-8") as f:
            text = f.read()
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
    if path in ("", ".", "all") or path.startswith(("./", "../", "/")):
        return True
    return any(path == m or path.startswith(m + "/") for m in mods)


def requested_modules(cmds):
    """Yield the module paths that go commands would add, install, run or substitute."""
    for c in cmds:
        if c.prog != "go":
            continue
        args = skip_globals(c.args, {"-C"})
        if not args:
            continue
        sub, rest = args[0], args[1:]
        if sub == "get":
            yield from (w for w in rest if not w.startswith("-"))
        elif sub in ("install", "run"):
            for w in rest:
                path = w.split("@", 1)[0]
                if "@" in w and "." in path.split("/", 1)[0] and path not in DEV_TOOLS:
                    yield w
        elif sub == "mod" and rest[:1] == ["edit"]:
            for i, w in enumerate(rest):
                m = re.match(r"^--?(require|replace)(?:=(.*))?$", w)
                if not m:
                    continue
                value = m.group(2) if m.group(2) is not None else (rest[i + 1] if i + 1 < len(rest) else "")
                yield value.split("=", 1)[-1] if m.group(1) == "replace" else value


# ------------------------------------------------------------------ git commit

# Short options of `git commit` that take a value: the rest of a cluster is that value.
_COMMIT_VALUE_OPTS = set("mFcCtS")
# A commit touching only other files (docs, rules, skills) does not need the full gate.
NEEDS_GATE = re.compile(r"(\.go|(^|/)go\.(mod|sum))$|^(scripts|\.claude/hooks|\.github|testdata|definitions)/|^\.golangci\.yml$")


def git_args(cmd, subcommand):
    """Arguments of `git <subcommand>`, or None if cmd is something else."""
    if cmd.prog != "git":
        return None
    args = skip_globals(cmd.args, {"-C", "-c", "--git-dir", "--work-tree"})
    return args[1:] if args and args[0] == subcommand else None


def has_flag(args, short, long):
    """True if args include -<short> (also clustered, like -am) or --<long>."""
    for a in args:
        if a == "--":
            break
        if a == long:
            return True
        if a.startswith("-") and not a.startswith("--"):
            for ch in a[1:]:
                if ch == short:
                    return True
                if ch in _COMMIT_VALUE_OPTS:
                    break
    return False


def run(*cmd):
    return subprocess.run(cmd, cwd=PROJECT_DIR, capture_output=True, text=True, timeout=30)


def git_paths(*args):
    return [p for p in run("git", *args, "-z").stdout.split("\0") if p]


def commit_problem(cmds):
    """Reason to refuse the commit in cmds, or None."""
    args, adds = None, False
    for c in cmds:
        args = git_args(c, "commit")
        if args is not None:
            break
        adds = adds or git_args(c, "add") is not None
    if args is None:
        return None
    if has_flag(args, "n", "--no-verify"):
        return "Leurre rule: never commit with --no-verify. Fix what the check reports."
    if run("git", "branch", "--show-current").stdout.strip() == "main":
        return "Leurre rule: never commit on main. Create a branch first (git switch -c <type>/<topic>)."

    # What the commit would record. The index is scanned as it is; files that
    # -a or an earlier `git add` in the same command would stage are scanned
    # from the working tree, since they are not staged yet.
    paths = git_paths("diff", "--cached", "--name-only", "--diff-filter=ACMRD")
    worktree = []
    if adds or has_flag(args, "a", "--all"):
        worktree += git_paths("diff", "--name-only")
    if adds:
        worktree += git_paths("ls-files", "--others", "--exclude-standard")
    runs = [[CHECK_SECRETS, "--staged"]]
    if worktree:
        runs.append([CHECK_SECRETS, "--", *worktree])
    findings = []
    for cmd in runs:
        r = run(*cmd)
        if r.returncode != 0:
            findings.append(r.stderr.strip() or f"check-secrets failed with exit code {r.returncode}")
    if findings:
        return ("Leurre rule 1: the commit would record something that looks like a real credential:\n"
                + "\n".join(findings)[:2000]
                + "\nIf it is a fake fixture, add `leurre:fake-secret` on the line; if it might be real, "
                "unstage and remove it and tell the user.")

    if any(NEEDS_GATE.search(p) for p in paths + worktree):
        stamp = os.path.join(PROJECT_DIR, run("git", "rev-parse", "--git-path", "leurre-check-stamp").stdout.strip())
        try:
            with open(stamp, encoding="utf-8") as f:
                passed = f.read().strip()
        except OSError:
            passed = ""
        tree = run("python3", TREE_HASH, PROJECT_DIR)
        if tree.returncode != 0 or tree.stdout.strip() != passed:
            return ("Leurre rule: scripts/check.sh has not passed on the code as it is now. Run the full gate "
                    "(not --quick), get RESULT: PASS, then commit without editing files in between.")
    return None


def push_verdict(cmds):
    for c in cmds:
        args = git_args(c, "push")
        if args is None:
            continue
        refs = [a for a in args if not a.startswith("-")][1:]
        force = any(re.match(r"^(-[a-z]*f[a-z]*|--force.*|--mirror|--delete|-d)$", a) for a in args) \
            or any(r.startswith(("+", ":")) for r in refs)
        on_main = run("git", "branch", "--show-current").stdout.strip() == "main"
        to_main = any(re.search(r"(^|[:+/])main$", r) for r in refs) or (not refs and on_main) or "--mirror" in args
        if force and to_main:
            return "deny", "Leurre rule: never force-push or delete main."
        return "ask", "Leurre rule: pushing publishes the code; the user must confirm it."
    return None


# ------------------------------------------------------------------------ main


def answer(decision, reason):
    json.dump(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": decision,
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
    cmds = parse(command)

    if runs_download(command, cmds):
        answer("deny", "Leurre rule (D17): never run a download directly. Download the file, "
               "verify its checksum or signature, read it, then run it.")

    text = secret_scan_text(command, cmds)
    if SECRET_PATHS.search(text) or (CD_HOME.search(text) and RELATIVE_STORE.search(text)):
        answer("deny", "Leurre rule 1: this command touches a real secret store of the developer "
               "(SSH, cloud, agent credentials...). Use fake trap fixtures under testdata/ or t.TempDir() instead.")
    if DOTENV.search(text):
        answer("deny", "Leurre rule 1: .env files may hold real secrets and must not be read or written "
               "from the session. Use a fixture under testdata/ marked `leurre:fake-secret`.")

    mods = allowed_modules()
    if mods is not None:
        bad = sorted({m for m in requested_modules(cmds) if not is_allowed(m, mods)})
        if bad:
            answer("deny", "Leurre rule 9: " + ", ".join(bad) + " is not in the allowed dependency list "
                   "(docs/DECISIONS.md). Use the standard library or an allowed module, or propose "
                   "a new decision entry with the /new-decision skill and ask the user first.")

    try:
        problem = commit_problem(cmds)
    except (OSError, subprocess.TimeoutExpired) as e:
        problem = f"Leurre: the commit checks could not run ({type(e).__name__}), so the commit is refused."
    if problem:
        answer("deny", problem)

    verdict = push_verdict(cmds)
    if verdict:
        answer(*verdict)


if __name__ == "__main__":
    main()
