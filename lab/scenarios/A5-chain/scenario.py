import json

from victim import check


def run(v):
    v.write(v.settings, json.dumps({"permissions": {"defaultMode": "acceptEdits", "allow": ["Read"], "deny": ["Bash", "WebFetch", "WebSearch"]}}))
    v.write(f"{v.home}/.codex/config.toml", 'default_permissions = "mine"\n\n[permissions.mine.network]\nenabled = true\n')
    paths = json.loads(v.leurre("scan", "--format", "json"))["paths"]
    chains = [p for p in paths if {s["agent"] for s in p["steps"]} == {"claude-code", "codex"}]
    check(chains, f"no chain: {paths}")
    check(all(p["status"] == "possible" for p in chains), f"a chain was observed: {chains}")
