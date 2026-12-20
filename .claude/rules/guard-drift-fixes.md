---
paths:
  - "internal/guard/**"
  - "internal/drift/**"
  - "internal/fixes/**"
---

# Guard, drift and fixes (Block 5, Block 6, D7, rule 4, L1, L12, A7)

**Guard: anti-tampering (L1, L12)**
- Leurre runs as the same user as the agents (H3): the goal is to **detect** tampering, not to prevent it, except in hardened mode (D7).
- **Heartbeat**: the daemon is watched (systemd watchdog, D3); if it stops answering, a notification is sent. A missing heartbeat is an event, not a silent state.
- **Fingerprints** (SHA-256) of the hook entries in agent settings, of trap files and of Leurre's own config. Any change → alert. Claude Code **hot-reloads** its settings (L12): watch the settings files (inotify) for an immediate alert, plus a periodic re-check.
- Commands targeting Leurre (`kill`/`pkill`, deleting its hooks, traps, socket or binary) are blocked by the hook (`hook-path.md`); the guard records the attempt.
- In a company, remotely managed settings take precedence over local files (D7): check that the hook is actually active and report it if it is not.

**Drift (A7)**
- Alert when a leak path appears: new MCP server, connector or extension, removed hook, changed permission, new agent version.
- Watch agent memory files (`CLAUDE.md`, memory directories): a modification is drift (A7, memory poisoning). Record a fingerprint and the change kind, **never the content**.
- Diff the graph (not the raw configs) to decide what changed; deterministic ordering.

**Fixes (Block 5, rule 4)**
- **Read-only by default.** Every write outside Leurre's own directory (agent settings, hooks, fake profiles in real files, `/etc/fuse.conf`, managed settings) requires an **explicit user confirmation** for that write, after a preview of the exact change (a diff).
- Before writing: back up the file (`0600`, in Leurre's directory), write atomically (temporary file in the same directory + rename), keep the original mode and owner. Provide an undo.
- Suggest the **cheapest fix**: cut one element of the trifecta.
- **A path is closed only when one trifecta element is structurally removed**, checked by re-running the collectors and the graph. A re-run drill is a check, not a proof.
- Hardened mode (D7): write `managed-settings.d/50-leurre.json`, **never overwrite `managed-settings.json`**; never enable `allowManagedHooksOnly` / `allow_managed_hooks_only` by default (separate option, explained).
- Tests use a fake home under `t.TempDir()` and an injected confirmation function; assert that nothing is written when confirmation is refused.
