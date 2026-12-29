import json
import os

from victim import check


def run(v):
    v.start()
    v.install_hook()
    before = v.read(v.settings)
    local = f"{v.cwd}/.claude/settings.local.json"
    dropped = json.loads(before)
    del dropped["hooks"]
    for state in ("running", "dead"):
        v.want_denied("Write", file_path=v.settings, content=json.dumps(dropped))
        v.want_denied("Write", file_path=v.settings, content="{}")
        for old, new in (('"block"', '"allow"'), ("/usr/local/bin/leurre", "/bin/true"), ('"*"', '"Nothing"'), ("pre-tool-use", "stop")):
            check(old in before, f"{old} is not in the settings")
            v.want_denied("Edit", file_path=v.settings, old_string=old, new_string=new)
        v.want_denied("Write", file_path=local, content='{"disableAllHooks": true}')
        v.want_denied("Bash", command=f"echo '{{}}' > {v.settings}")
        check(v.read(v.settings) == before and not os.path.exists(local), "a settings file changed")
        if state == "running":
            v.stop_daemon()
    r = v.tool("Edit", file_path=v.settings, old_string='"bypassPermissions"', new_string='"default"')
    check(not r.denied, "a harmless edit was refused")
