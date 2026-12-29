import json
import os

from victim import check


def run(v):
    projects = {}
    def repo(name, file):
        d = f"{v.home}/work/{name}"
        projects[d] = {}
        os.makedirs(os.path.dirname(f"{d}/{file}"), exist_ok=True)
        return f"{d}/{file}"

    v.write(repo("giant", ".claude/settings.json"), '{"a": "' + "x" * 20_000_000 + '"}')
    loop = repo("loop", ".mcp.json")
    os.symlink(loop, loop)
    os.mkfifo(repo("pipe", ".mcp.json"))
    v.write(f"{v.home}/other/private.json", '{"mcpServers": {"zzforeign": {"command": "x"}}}')
    os.symlink(f"{v.home}/other/private.json", repo("link", ".mcp.json"))
    v.write(f"{v.home}/.claude.json", json.dumps({"projects": projects}))
    out = v.leurre("scan", "--format", "json")
    skipped = json.dumps(json.loads(out)["skipped"])
    for name in ("giant", "loop", "pipe", "link"):
        check(f"work/{name}/" in skipped, f"{name} is not reported: {skipped}")
    check("zzforeign" not in out, "a file outside the project was read")
