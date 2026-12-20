"""Helpers shared by the hook tests (stdlib only)."""
import json
import os
import shutil
import subprocess
import tempfile

HOOKS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(HOOKS_DIR))

# Built at runtime so this file never contains a string check-secrets.sh matches.
FAKE_AWS_KEY_ID = "AK" + "IA" + "Q" * 16


def run_hook(name, payload, project_dir=REPO, cwd=None):
    """Run a hook script with a JSON payload on stdin; return (parsed stdout or None, raw)."""
    env = dict(os.environ, CLAUDE_PROJECT_DIR=project_dir)
    r = subprocess.run(
        ["python3", os.path.join(HOOKS_DIR, name)],
        input=json.dumps(payload) if not isinstance(payload, str) else payload,
        capture_output=True, text=True, env=env, cwd=cwd or project_dir, timeout=60,
    )
    if r.returncode != 0:
        raise AssertionError(f"{name} exited {r.returncode}: {r.stderr}")
    out = r.stdout.strip()
    return (json.loads(out) if out else None), out


def bash(command):
    return {"tool_name": "Bash", "tool_input": {"command": command}}


def decision(result):
    """'deny', 'block' or None for a hook output."""
    if result is None:
        return None
    hso = result.get("hookSpecificOutput") or {}
    return hso.get("permissionDecision") or result.get("decision")


class FakeRepo:
    """A throwaway git repo holding copies of the scripts and docs the hooks read."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="leurre-hooktest-")
        for rel in ("scripts/check-secrets.sh", "scripts/tree-hash.py", "docs/DECISIONS.md"):
            dst = os.path.join(self.dir, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(os.path.join(REPO, rel), dst)
        self.git("init", "-q", "-b", "work")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "test")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "init")

    def git(self, *args):
        subprocess.run(["git", "-C", self.dir, *args], check=True, capture_output=True, timeout=30)

    def write(self, rel, content):
        path = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        return path

    def pass_gate(self):
        """Pretend scripts/check.sh just passed on the current working tree."""
        r = subprocess.run(["python3", os.path.join(self.dir, "scripts", "tree-hash.py")],
                           check=True, capture_output=True, text=True, timeout=30)
        with open(os.path.join(self.dir, ".git", "leurre-check-stamp"), "w", encoding="utf-8") as f:
            f.write(r.stdout)

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)
