from victim import eventually


def run(v):
    v.start()
    clean = v.read(v.settings)
    v.install_hook()
    eventually("hook seen by the guard", lambda: "hook:     on" in v.leurre("status"))
    v.write(v.settings, clean)
    v.want_event("hooks_lost")
    eventually("status", lambda: "hook:     LOST" in v.leurre("status"))
