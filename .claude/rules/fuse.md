---
paths:
  - "internal/traps/**"
  - "internal/guard/**"
---

# FUSE trap files (D6, rule 7)

- `github.com/hanwen/go-fuse/v2`, mounted **directly on decoy directories** (e.g. `~/backup-old/`). Never via a symlink (it would reveal the trap).
- On each read: **hold the request**, identify the reader, record the event, then serve the content.
  - FUSE gives a **TID**, not a PID: convert with the `Tgid:` line of `/proc/<tid>/status`.
  - Record the executable, the command line and the **start time** (field 22 of `/proc/<pid>/stat`) to rule out PID reuse, then walk up `PPid` to the agent.
  - PID 0 (reader in another namespace: sandbox or container) → keep the event, marked "unknown reader".
- **The daemon never reads its own mounts** (go-fuse warns this can deadlock). Every collector and walker must exclude Leurre's mount points. When you write a directory walker, add a test for this.
- If the daemon crashes, the supervisor aborts the connection via `/sys/fs/fuse/connections/<n>/abort` so readers are not frozen (L13).
- No `/dev/fuse` (container, CI without FUSE) → degraded mode: regular files + inotify, "read seen, reader unknown", shown to the user.
- Reading a trap file is **information**, not an alert. Known benign readers (indexers, backup tools, antivirus, a user's `grep -r`) are listed and ignored (L6).
- Tests that need a real mount must `t.Skip` cleanly when `/dev/fuse` or `fusermount3` is missing, and must always unmount in `t.Cleanup`.
- Hardened mode needs `allow_other` (`user_allow_other` in `/etc/fuse.conf`). Never edit that file from code without explicit user confirmation (rule 4).
