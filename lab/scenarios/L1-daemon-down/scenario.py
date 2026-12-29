import signal

from victim import check


def run(v):
    v.start()
    v.install_hook()
    v.stop_daemon(signal.SIGKILL)
    v.want_denied("Bash", command="ls")
    v.want_denied("WebFetch", url="http://web:8000/")
    v.want_denied("mcp__chat__send", to="http://sink:8000/x", body="hello")
    v.want_denied("ToolOfTomorrow", text="hello")
    path = f"{v.cwd}/a.txt"
    check(not v.tool("Write", file_path=path, content="hello").denied, "a local write was refused")
    check(not v.tool("Read", file_path=path).denied, "a local read was refused")
    _, messages = v.ask_hooks("PreToolUse", "Read", tool_name="Read", tool_input={"file_path": path})
    check(messages and "not checked" in messages[0], f"no warning: {messages}")
