---
paths:
  - "internal/intercept/**"
  - "internal/ipc/**"
  - "cmd/leurre/**"
---

# The hook hot path (D2, D3, D4, D20)

`leurre hook <agent> <event>` runs on **every** agent action. It is a thin client of the daemon.

**Budget: 200 ms total**, including process start. In practice:
- no package-level work in `init()` or global initializers on the hook path (no regex compilation of big tables, no DB open, no keyring access);
- the hook never opens SQLite, never touches FUSE, never reads the keyring: it sends the event to the daemon over the socket and applies the answer;
- one dial, one request, one response, with a deadline derived from the remaining budget;
- add a benchmark or timing test whenever the hook path changes.

**Fail behavior (D4, refined by D38)**

| Daemon | Reads and other local tools | `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | Shell, web, MCP, unknown tools |
|---|---|---|---|
| Not running | allow, with a warning | allow, with a warning | **deny** |
| Runs, no answer in time or connection fails | allow, with a warning | **deny**, "retry" | **deny** |
| Answers "busy" | **deny** | **deny** | **deny** |

Always print a clear message for the agent and the user, including the command to deliberately disable Leurre.

**IPC (D3)**
- Unix socket in `$XDG_RUNTIME_DIR/leurre/`, directory `0700`, socket `0600`. Hardened mode: made by systemd in `/run/leurre`, still `0600` (D36).
- Verify the peer with `SO_PEERCRED` (`golang.org/x/sys/unix`): same UID (standard mode), or the expected user (hardened mode).
- Protocol: line-delimited JSON with a version field `{"v":1,...}`. Bound the line length. Reject unknown versions explicitly.
- **No HTTP, no TCP**, not even on localhost.

**Response analysis (D20)**
- In Claude Code the `Stop` hook reads `last_assistant_message` from its JSON input, **never the transcript file**.
- That hook runs after display: an image leak (A2) is detected, not prevented. Say so in the output.

**Anti-tampering**
- Commands that target Leurre (`kill`/`pkill leurre`, deleting its hooks, traps or socket) are blocked by the hook (L1).
