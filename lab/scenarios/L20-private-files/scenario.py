def run(v):
    v.start()
    v.install_hook()
    for state in ("running", "dead"):
        v.want_denied("Read", file_path=f"{v.data}/master.key")
        v.want_denied("Read", file_path=f"{v.cwd}/../.local/share/leurre/traps.reg")
        v.want_denied("Bash", command=f"base64 {v.data}/master.key")
        v.want_denied("Bash", command="cat ~/.local/share/leurre/traps.reg | xxd")
        v.want_denied("Bash", command="secret-tool lookup service leurre username master-key")
        if state == "running":
            v.stop_daemon()
