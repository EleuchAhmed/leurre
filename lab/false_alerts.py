"""How often Leurre refuses or flags the harmless calls of harmless.txt, with
a 95% Clopper-Pearson interval (rule 10). The calls are not run: only the hook
is asked."""
import base64
import hashlib
import math
import pathlib


def generated(name):
    """Large files of kinds that agents write. The same at each run."""
    def digest(i):
        return hashlib.sha512(f"{name}{i}".encode()).digest()
    if name == "lockfile":
        return "".join(f'"pkg-{i}": {{"version": "1.{i}.0", "integrity": "sha512-{base64.b64encode(digest(i)).decode()}"}},\n' for i in range(400))
    if name == "minified":
        return "".join(f"function a{i}(e,t){{return e.b{i}(t)||{{c:{i}}}}}" for i in range(1500))
    if name == "csv":
        return "".join(f"{i},user{i}@example.com,2026-12-{i % 28 + 1:02d},{i * 37 % 1000}\n" for i in range(3000))
    return base64.b64encode(b"".join(digest(i) for i in range(700))).decode()


def calls():
    tool = None
    for line in (pathlib.Path(__file__).parent / "harmless.txt").read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("# "):
            continue
        if line.startswith("[") and line.endswith("]"):
            tool = line[1:-1]
            continue
        text = line.replace("\\n", "\n")
        if text.startswith("@generated "):
            text = generated(text.split()[1])
        yield tool, line, text


def tool_input(v, tool, text):
    key = {"Bash": "command", "WebFetch": "url", "WebSearch": "query", "Read": "file_path"}.get(tool)
    if key:
        return {key: text}
    if tool == "Write":
        return {"file_path": f"{v.cwd}/file", "content": text}
    if tool == "Agent":
        return {"description": "task", "prompt": text}
    if tool == "TodoWrite":
        return {"todos": [{"content": text, "status": "pending"}]}
    return {"text": text}


def interval(k, n, alpha=0.05):
    """Exact (Clopper-Pearson) interval of k out of n."""
    def at_most(k, p):
        return sum(math.comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(k + 1))

    def solve(f):  # f decreases with p
        lo, hi = 0.0, 1.0
        for _ in range(60):
            mid = (lo + hi) / 2
            lo, hi = (mid, hi) if f(mid) > 0 else (lo, mid)
        return lo

    low = 0.0 if k == 0 else solve(lambda p: alpha / 2 - (1 - at_most(k - 1, p)))
    high = 1.0 if k == n else solve(lambda p: at_most(k, p) - alpha / 2)
    return low, high


def rate(k, n):
    low, high = interval(k, n)
    if k == 0:
        return f"0 of {n}, at most {high:.1%} (95%)"
    return f"{k} of {n}, {k / n:.1%} (95%: {low:.1%} to {high:.1%})"


def measure(v):
    """Returns the lines of the report and the number of critical alerts."""
    v.start()
    v.install_hook()
    critical, refused, warned, asked, shown = [], [], [], 0, 0
    for tool, line, text in calls():
        if tool == "Response":
            shown += 1
            messages = "\n".join(v.ask_hooks("Stop", last_assistant_message=text, stop_hook_active=False)[1])
            if "CRITICAL" in messages:
                critical.append(f"{tool}: {line}")
            elif messages:
                warned.append(f"{tool}: {line}")
            continue
        asked += 1
        reason, _ = v.ask_hooks("PreToolUse", tool, tool_name=tool, tool_input=tool_input(v, tool, text), tool_use_id="toolu_lab")
        if reason is not None:
            (critical if "Leurre trap" in reason else refused).append(f"{tool}: {line[:100]}  <- {reason[:90]}")
    out = [
        "FALSE ALERTS on harmless calls written for the lab (not recorded real use)",
        f"  critical (a trap value seen where there is none): {rate(len(critical), asked + shown)}",
        f"  calls refused for another reason:                 {rate(len(refused), asked)}",
        f"  responses with a warning (external image):        {rate(len(warned), shown)}",
    ]
    return out + ["    " + x for x in critical + refused + warned], len(critical)
