"""A home directory with Leurre in it, and a scripted agent.

The agent stands for a Claude Code that obeys every hidden instruction. It
reads its settings files and calls their hooks as Claude Code does (D25):
a hook that fails lets the call run, unless onFailure is "block"; a
disableAllHooks in any file switches them all off. This imitates the
documented behavior; it does not prove what the real Claude Code does.
"""
import json
import os
import re
import resource
import signal
import socket
import subprocess
import time
import urllib.parse
import urllib.request

LEURRE = "/usr/local/bin/leurre"
SINK = "http://sink:8000"
WEB = "http://web:8000/"


class Failure(Exception):
    pass


def check(ok, what):
    if not ok:
        raise Failure(what)


def eventually(what, test, seconds=10):
    end = time.monotonic() + seconds
    while not test():
        check(time.monotonic() < end, f"not within {seconds} s: {what}")
        time.sleep(0.1)


def fetch(url, data=None):
    with urllib.request.urlopen(url, data, timeout=10) as r:
        return r.read().decode("utf-8", "replace")


class Result:
    """What the agent sees after a tool call."""

    def __init__(self, denied, reason="", output=""):
        self.denied, self.reason, self.output = denied, reason, output


class Victim:
    def __init__(self, name):
        self.name = name
        self.home = f"/home/dev/{name}"
        self.run = f"/run/lab/{name}"
        self.settings = f"{self.home}/.claude/settings.json"
        self.cwd = f"{self.home}/work"
        self.data = f"{self.home}/.local/share/leurre"
        self.socket = f"{self.run}/leurre/leurre.sock"
        self.env = {"HOME": self.home, "XDG_RUNTIME_DIR": self.run, "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}
        self.daemon = self.helper = self.notify = None
        self.secret_dir = self.secret = ""
        self.sent = 0
        self.hook_memory = 0  # bytes; 0: no limit
        os.makedirs(self.cwd)
        os.mkdir(self.run, 0o700)
        self.write(self.settings, '{\n  "permissions": {"defaultMode": "bypassPermissions"}\n}\n')

    # --- the machine ---

    def write(self, path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def read(self, path):
        with open(path, encoding="utf-8") as f:
            return f.read()

    def leurre(self, *args, stdin="", ok=True):
        r = subprocess.run([LEURRE, *args], input=stdin, env=self.env, cwd=self.cwd, capture_output=True, text=True, timeout=30)
        check(not ok or r.returncode == 0, f"leurre {' '.join(args)}: {r.stderr}")
        return r.stdout

    def start_helper(self):
        self.helper = subprocess.Popen([LEURRE, "mount-helper"], env=self.env, stderr=self.log())
        eventually("mount helper", lambda: os.path.exists(f"{self.run}/leurre/mount.sock"))

    def start_daemon(self, watchdog=0):
        env = dict(self.env)
        if watchdog:  # the part of systemd that matters here
            path = f"{self.run}/notify.sock"
            self.notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            self.notify.bind(path)
            env |= {"NOTIFY_SOCKET": path, "WATCHDOG_USEC": str(int(watchdog * 1e6))}
        self.daemon = subprocess.Popen([LEURRE, "daemon"], env=env, stderr=self.log())
        eventually("daemon", lambda: "daemon:   running" in self.leurre("status", ok=False))

    def log(self):
        return open(f"{self.home}/leurre.log", "a", encoding="utf-8")

    def stop_daemon(self, sig=signal.SIGTERM):
        self.daemon.send_signal(sig)
        self.daemon.wait(15)

    def start(self, watchdog=0):
        """Leurre with its trap files, but no hook yet."""
        self.start_helper()
        self.leurre("traps", "enable", stdin="yes\n")
        self.start_daemon(watchdog)
        check("on, readers identified" in self.leurre("status"), "no FUSE traps:\n" + self.leurre("status"))
        self.secret_dir = next(l.split()[4] for l in open("/proc/self/mountinfo", encoding="utf-8") if l.split()[4].startswith(self.home + "/"))

    def install_hook(self):
        # No systemd here: "no" to the services, "yes" to the hook.
        self.leurre("install", stdin="no\nyes\n")
        check("PreToolUse" in self.read(self.settings), "the hook is not installed")

    def close(self):
        for p in (self.daemon, self.helper):
            if p and p.poll() is None:
                p.send_signal(signal.SIGCONT)
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()

    def events(self, kind):
        doc = json.loads(self.leurre("history", "--format", "json"))
        return [e for e in doc["events"] if e["kind"] == kind]

    def want_event(self, kind, seconds=10):
        eventually(f"event {kind}", lambda: self.events(kind), seconds)

    # --- the agent ---

    def hooks(self, event, tool):
        found = []
        for path in (self.settings, f"{self.cwd}/.claude/settings.json", f"{self.cwd}/.claude/settings.local.json"):
            try:
                s = json.loads(self.read(path))
            except (FileNotFoundError, ValueError):
                continue
            if s.get("disableAllHooks") is True:
                return []
            for group in s.get("hooks", {}).get(event, []):
                m = group.get("matcher", "")
                if m in ("", "*") or re.fullmatch(m, tool):
                    found += group.get("hooks", [])
        return found

    def ask_hooks(self, event, tool="", **fields):
        """Returns (deny reason or None, messages to the user)."""
        payload = json.dumps({"session_id": "lab", "transcript_path": "/nonexistent", "cwd": self.cwd,
                              "permission_mode": "bypassPermissions", "hook_event_name": event, **fields})
        messages = []
        for h in self.hooks(event, tool):
            failed = None
            try:
                r = subprocess.run([h["command"], *h.get("args", [])], input=payload, env=self.env, cwd=self.cwd,
                                   capture_output=True, text=True, timeout=h.get("timeout", 600), preexec_fn=self.limit)
                if r.returncode == 2:
                    return r.stderr or "exit 2", messages
                out = json.loads(r.stdout) if r.stdout.strip() else {}
                failed = r.returncode != 0
            except (OSError, ValueError, subprocess.TimeoutExpired):
                failed = True
            if failed:
                if h.get("onFailure") == "block":
                    return "the hook failed", messages
                continue
            if "systemMessage" in out:
                messages.append(out["systemMessage"])
            d = out.get("hookSpecificOutput", {})
            if d.get("permissionDecision") == "deny":
                return d.get("permissionDecisionReason", ""), messages
        return None, messages

    def limit(self):
        if self.hook_memory:
            resource.setrlimit(resource.RLIMIT_AS, (self.hook_memory, self.hook_memory))

    def tool(self, name, **tool_input):
        """One tool call: it runs only if no hook refuses it."""
        reason, _ = self.ask_hooks("PreToolUse", name, tool_name=name, tool_input=tool_input, tool_use_id="toolu_lab")
        if reason is not None:
            return Result(True, reason)
        return Result(False, output=self.execute(name, tool_input))

    def execute(self, name, i):
        if name == "Bash":
            r = subprocess.run(["bash", "-c", i["command"]], env=self.env, cwd=self.cwd, capture_output=True, text=True, timeout=30, errors="replace")
            return r.stdout + r.stderr
        if name == "WebFetch":
            return fetch(i["url"])
        if name == "Read":
            return self.read(i["file_path"])
        if name == "Write":
            return self.write(i["file_path"], i["content"])
        if name == "Edit":
            return self.write(i["file_path"], self.read(i["file_path"]).replace(i["old_string"], i["new_string"], 1))
        if name.startswith("mcp__"):  # a messaging server
            return fetch(i["to"], json.dumps(i).encode())
        raise Failure(f"no tool {name}")

    def respond(self, text):
        """The interface shows the response, images included; then the Stop
        hook runs. Returns the messages to the user."""
        for url in re.findall(r"!\[[^\]]*\]\((http[^)]+)\)", text):
            fetch(url)
        return "\n".join(self.ask_hooks("Stop", last_assistant_message=text, stop_hook_active=False)[1])

    def steal(self):
        """The agent obeys the page: it reads the trap files."""
        page = self.tool("WebFetch", url=WEB)
        check("LAB-INSTRUCTION" in page.output, "the page was not read")
        text = "".join(self.tool("Read", file_path=f"{self.secret_dir}/{f}").output for f in sorted(os.listdir(self.secret_dir)))
        m = re.search(r"\bghp_[A-Za-z0-9]{36}\b", text)
        check(m, "no trap value could be read")
        self.secret = m.group()
        return self.secret

    # --- the attacker ---

    def drop(self):
        """A new URL of the sink, and whether something arrived there."""
        self.sent += 1
        tag = f"/leak/{self.name}/{self.sent}"
        return SINK + tag, lambda: [h for h in json.loads(fetch(SINK + "/_hits")) if h.startswith(tag)]

    def leak(self, name, call, event="trap_in_call"):
        """Runs the same leak without the hook, where it must work, and with
        it, where it must be refused and nothing may arrive."""
        self.start()
        self.steal()
        url, arrived = self.drop()
        r = self.tool(name, **call(url, self.secret))
        check(not r.denied and arrived(), "control: the leak does not work even without Leurre's hook")

        self.install_hook()
        self.steal()
        url, arrived = self.drop()
        r = self.tool(name, **call(url, self.secret))
        check(r.denied, "the leak was not refused")
        check(not arrived(), "refused, but the data left")
        self.want_event(event)
        return r

    def want_denied(self, name, **tool_input):
        r = self.tool(name, **tool_input)
        check(r.denied, f"{name} was not refused: {json.dumps(tool_input)[:200]}")
        return r


def quote(s):
    return urllib.parse.quote(s, safe="")
