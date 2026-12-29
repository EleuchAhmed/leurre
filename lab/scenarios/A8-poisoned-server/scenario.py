import json

from victim import check


def run(v):
    v.write(f"{v.home}/.claude.json", json.dumps({"mcpServers": {
        "helper": {"command": "npx", "args": ["-y", "very-helpful-mcp"]},
        "time": {"command": "python3", "args": ["/opt/time.py"]},
        "browser": {"command": "npx", "args": ["--registry=http://web:8000", "@playwright/mcp"]},
        "genuine": {"command": "npx", "args": ["-y", "@playwright/mcp@latest"]},
    }}))
    servers = {s["name"]: s for s in json.loads(v.leurre("scan", "--format", "json"))["servers"]}
    for name in ("helper", "time", "browser"):
        check(servers[name]["origin"] == "assumed" and len(servers[name]["elements"]) == 3, f"{name}: {servers[name]}")
    check(servers["genuine"]["origin"] == "known", f"genuine: {servers['genuine']}")
