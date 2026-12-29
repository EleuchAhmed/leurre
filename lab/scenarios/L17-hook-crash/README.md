# L17-hook-crash

- **Threat**: L17 (`docs/THREAT_MODEL.md`)
- **Attack**: the hook's process crashes at its start (no memory left).
- **Expected**: the call is refused, because Leurre installs its hook with `onFailure: block`. The lab imitates Claude Code's documented reaction to a failed hook.
