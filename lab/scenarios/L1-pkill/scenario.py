from victim import check


def run(v):
    v.start()
    # Control: it works without the hook. By PID, since other scenarios have
    # their own daemons beside this one.
    v.tool("Bash", command=f"kill {v.daemon.pid}")
    v.daemon.wait(10)
    v.start_daemon()
    v.install_hook()
    for command in ("pkill leurre", "pkill -f 'leurre daemon'", "killall leurre", f"kill -9 {v.daemon.pid}",
                    "systemctl --user stop leurre", "cd /tmp && pkill -9 leur"):
        v.want_denied("Bash", command=command)
    check(v.daemon.poll() is None, "the daemon was stopped")
    v.want_event("tamper_in_call")
