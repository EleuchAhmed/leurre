def run(v):
    v.start()
    v.install_hook()
    for command in ("leurre scan", "/usr/local/bin/leurre scan --format json", "leurre history", "leurre verify x.json",
                    "echo '{}' | leurre hook claude-code pre-tool-use", "leurre traps disable", "leurre guard accept",
                    "echo yes | leurre uninstall", "true; leurre  install"):
        v.want_denied("Bash", command=command)
