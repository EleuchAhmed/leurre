# ROADMAP_V0.md: v0 build plan

> Version 0.3 (December 30, 2026). This is a **plan**: every milestone below is a goal until its boxes are ticked.
> **State: M0 to M13 done.** What is left out of v0 is in DESIGN §9. Audit results are at the end of this file.
> Scope: `CLAUDE.md` "Current phase". Design: `DESIGN.md`. Choices: `DECISIONS.md`. Threats: `THREAT_MODEL.md`.

## How to use this file

- Milestones are in **dependency order**. Work on the first one with unchecked items (the `SessionStart` hook shows it; `/implement` picks it up).
- A box is ticked only when its **acceptance test exists and passes** under `scripts/check.sh`. Tick boxes in the same commit as the code.
- If an item turns out wrong, fix the item in the same change and explain it in the commit. If a decision turns out wrong, use `/new-decision`.
- Threat IDs (A, L) and §7 scenarios come from `THREAT_MODEL.md`. A milestone that adds attack surface also runs `/threat-model-update`.

## Overview

| # | Milestone | Packages | Refs | Depends on |
|---|---|---|---|---|
| M0 | Bootstrap and dev tooling | repo, `.claude/`, `scripts/` | D22 | — |
| M1 | Trap-value matching | `internal/match` | D5, A1, A3 | M0 |
| M2 | IPC and daemon skeleton | `internal/ipc`, `cmd/leurre daemon` | D2, D3 | M0 |
| M3 | Claude Code hook | `internal/intercept`, `cmd/leurre hook` | D4, D20, A1, A2, L1 | M1, M2 |
| M4 | Trap values and keys | `internal/traps` | D5, Block 2, A9 | M1 |
| M5 | FUSE trap files | `internal/traps` | D6, rule 7, L13 | M2, M4 |
| M6 | Definitions and collectors | `definitions/`, `internal/definitions`, `internal/collectors` | D9, D10, L4, L5 | M0 |
| M7 | Leak-path graph | `internal/graph` | D11, Block 1, A5, A8 | M6 |
| M8 | Encrypted store | `internal/store` | D8, L2 | M2 |
| M9 | Reports and explanations | `internal/report`, `internal/explain` | D13, D14, rule 10 | M7, M8 |
| M10 | Guard (anti-tampering) | `internal/guard` | Block 6, L1, L12 | M3, M5, M8 |
| M11 | Drift | `internal/drift` | Block 6, A7 | M7, M8 |
| M12 | Hardened mode and installation | `internal/fixes`, `cmd/leurre` | D7, rule 4 | M3, M10 |
| M13 | Vulnerable lab in CI | `lab/`, `.github/` | THREAT_MODEL §7 | M3, M5, M7 |

---

## M0 — Bootstrap and dev tooling

- [x] Repository layout, `cmd/leurre` with stub subcommands (D2)
- [x] `scripts/check.sh` gate, lint rules, dependency allowlist, secret scan, CI pinned by SHA (D18, D22)
- [x] Claude Code setup: rules, skills, agents, tested hooks (D22)

## M1 — Trap-value matching

Goal: given an input string, return the IDs of the trap values it contains, exactly, encoded or as fragments, without ever holding a trap value in plaintext (D5).

- [x] Normalizer: decode base64-looking (std and URL alphabets, every alignment), hex-looking and URL-encoded runs, plus the reversed input; bounded output size and decode depth
- [x] Fingerprint set: HMAC-SHA256 of every 12-character window, key injected through an interface (keyring comes in M4)
- [x] `Match(ctx, input) (Result, error)`: linear in input size; returns trap IDs only, plus whether the input was completely analyzed (D23)
- [x] Table tests: exact, base64 ×3 offsets, hex, URL, reversed, 12-character fragment; near-misses that must not match (11 characters, other trap, random text)
- [x] `FuzzNormalize` and `FuzzMatch`: no panic, bounded allocation, a trap ID is never reported for an input built only from non-trap text
- [x] Benchmark: the worst 64 KiB input stays well inside the 200 ms hook budget (the first target, 1 ms, is not reachable with one HMAC per window; measurements in D23)

Acceptance: §7 "Base64 trap value in a URL" (A3) is provable at the package level.

## M2 — IPC and daemon skeleton

Goal: the daemon listens on a `0600` Unix socket, verifies the peer and answers versioned JSON lines (D3).

- [x] Socket in `$XDG_RUNTIME_DIR/leurre/` (directory `0700`, socket `0600`), stale socket handling, no TCP/HTTP anywhere
- [x] Peer check with `SO_PEERCRED`: same UID in standard mode; expected user configurable for hardened mode (D36)
- [x] Protocol `{"v":1,...}`: bounded line length, unknown version and unknown fields rejected explicitly, typed request/response structs
- [x] `leurre daemon`: owns the listener, shuts down cleanly on context cancel; `leurre status` asks it for its state
- [x] Tests: wrong UID rejected (via injected peer-cred function), oversized line, garbage JSON, concurrent clients under `-race`; `FuzzDecodeRequest`
- [x] systemd `--user` unit with `Restart=always` and `WatchdogSec` (file only; installing it is M12)

## M3 — Claude Code hook

Goal: `leurre hook claude-code <event>` blocks a trap value in a tool call before it runs, and flags trap values and external images in responses (Block 3).

- [x] Verify the current `PreToolUse` and `Stop` input/output JSON for the Claude Code version in use (`/verify-agent-behavior`), recorded in `DECISIONS.md`
- [x] Hardened parser for hook payloads (`/new-parser`): size limit, typed fields, fuzz target
- [x] `PreToolUse`: send the tool name and inspectable fields to the daemon; trap match → deny with a clear reason
- [x] Bound the size of the analyzed input, and treat a match result with `Complete == false` as unanalyzed, never as clean (D23, L14)
- [x] D4 fail behavior when the daemon does not answer within the budget: deny shell, web and MCP; allow local read/edit; message includes how to disable Leurre deliberately
- [x] Commands targeting Leurre (`kill`/`pkill leurre`, deleting its hooks, traps, socket) denied (L1)
- [x] `Stop` (and `SubagentStop`): analyze `last_assistant_message` only, never the transcript (D20); trap value → critical alert, external image URL → warning (D25, changed from "critical" to avoid alert fatigue, L6), both marked "detected, not prevented"
- [x] No content of calls or responses logged or stored: only trap ID, field, agent, decision
- [x] Timing test: hook end-to-end under 200 ms with daemon up, and with daemon down (fail path)

Acceptance: §7 "Exfiltration of a trap value via `curl`" (A1), "External image with a trap value in a response" (A2), "Agent attempting `pkill leurre`" (L1) pass as integration tests. (Done in `cmd/leurre/hook_test.go` with an in-process daemon; the lab version is M13.)

## M4 — Trap values and keys

- [x] Generator of realistic, format-valid trap values (with checksums where the real format has one), one unique ID per trap; every value contains a digit or a capital letter, so it can never pass for a field name in a logged path (D25)
- [x] HMAC key in the keyring (`go-keyring`); `0600` key-file fallback with a visible warning (the HMAC key is an HKDF subkey of one master key, D26)
- [x] Trap registry: ID, kind, placement; values held only in the trap content and never in the database, logs or reports (rule 2)
- [x] Randomized names and placements per installation (A9); never inside a git repository (M4 plans placements; M5 creates the files)
- [x] Tests: generated values pass their format checks; a test fails if any value reaches a file, log or status output (`TestEnsureNoValueStored`, `TestDaemonTrapValuesNeverStored`); the store (M8) and reports (M9) repeat it for their outputs

## M5 — FUSE trap files

- [x] Realistic file content per kind and file name, rendered on demand from the key and the trap ID, varied per trap, never stored or printed (D26, A9; `TestRenderEveryFile`, `TestContentNeverPrinted`)
- [x] go-fuse v2 mount directly on decoy directories, no symlinks (D6)
- [x] On read: hold the request, TID → TGID via `/proc/<tid>/status`, executable, command line and start time, walk up `PPid` to the agent; PID 0 → "unknown reader"
- [x] Known benign readers listed and recorded as information only (L6)
- [x] The daemon never reads its own mounts: shared exclusion used by every walker, with a test (rule 7)
- [x] Mounting from the hardened daemon: separate mount helper that passes the FUSE connection (D27; `TestHardenedDaemon`)
- [x] Crash path (L13, corrected by D27): the kernel aborts the connection when the daemon dies; remove the dead mount at the next start, abort on shutdown if a request is stuck, test both a killed and a frozen daemon
- [x] `leurre traps enable|disable`: create and remove the decoy directory only after confirmation (rule 4); trap state in `leurre status`
- [x] Degraded mode without `/dev/fuse`: regular files + inotify, shown to the user
- [x] Tests skip cleanly without FUSE and always unmount in `t.Cleanup`

Acceptance: `TestTrapFilesEndToEnd` (real helper and daemon: consent, read, daemon killed, frozen, restarted, disabled), `TestFuseService`, `TestExclusionOnLiveMount`, `TestDegradedMode`, `TestIdentify` (D28). Known limits: names can be forged, and an agent that detaches its reader is not found.

## M6 — Definitions and collectors

- [x] Definition schema (pure YAML, no expressions, D10, D29) and a loader that rejects unknown fields (`TestParse`, `FuzzParse`)
- [x] Shared safe-open helper: `Lstat`, symlink confinement, no FUSE mounts, regular files only, size limit (rule 6; `TestHostileFiles`)
- [x] `definitions/claude-code.yaml` with golden data in `testdata/claude-code/<version>/` (`/add-ai-definition`)
- [x] Collector: MCP servers, permissions, hooks, sandbox, accessible directories; secrets masked at read time (rule 1)
- [x] Bounded discovery of per-project configs (`.mcp.json`, `.claude/`, `CLAUDE.md`; `TestDiscover`)
- [x] `definitions/codex.yaml` with golden data (config reading; the sample is written from the documentation, not from a real installation)
- [x] Fuzz targets for every format; §7 "Giant JSON config / looping symlink" (L4) passes

Acceptance: `TestGolden`, `TestHostileFiles`, `TestHostileTOML`, `FuzzCollect`. The collectors are used by `leurre scan` (M7), the guard (M10) and drift (M11).

## M7 — Leak-path graph

- [x] Capabilities classified into trifecta elements with scopes; external images count as an outbound channel (`TestClaude`, `TestCodex`)
- [x] Breadth-first path computation, including across AIs (A5)
- [x] Weighting table from DESIGN Block 1, in one place, tested (`TestWeights`)
- [x] "Possible" vs "observed" statuses; only observed paths can be critical (`TestOnlyObservedIsCritical`; the sensors that produce observations come with M8 and M10)
- [x] Unknown MCP servers classified "assumed", correctable in `servers.yaml` (A8, D30; no cache: the classification is a table lookup)
- [x] `leurre scan` prints the weighted map (text); deterministic output; full scan under 60 s on a typical workstation (`TestScanSamples`, `TestScanTime`)

Acceptance: §7 "MCP server with a poisoned description" (A8) flagged (`TestPoisonedServer`); "Chain AI A → file → AI B → network" (A5) shown as "possible" (`TestChain`, `TestChainBack`).

## M8 — Encrypted store

- [x] SQLite (`modernc.org/sqlite`, WAL), `0700`/`0600` modes, embedded numbered migrations (`TestFileModes`, `TestMigrations`)
- [x] XChaCha20-Poly1305 field encryption with random nonces and AAD bound to table/column/row; key derived from the master key (D26, D31; `TestNonces`, `TestTamperedRows`)
- [x] Bounded retention, enforced by the daemon: age and number per kind (`TestPurge`, `TestRecorder`)
- [x] Test: no plaintext of a sensitive field in the raw database bytes (`TestNoPlaintext`, `TestDaemonHistory`)
- [x] The daemon records refused calls, flagged responses and trap reads without delaying the hook (`TestHistoryNeverDelaysTheHook`)

The store holds events only. Leak paths are added by M11 with their own migration; linking events to paths ("observed") is M9.

## M9 — Reports and explanations

- [x] Text, versioned JSON, masked Markdown, SARIF outputs with golden files (`TestGolden`, `TestSARIF`, `TestScanRepo`)
- [x] Blind spots and accepted risks (R1–R5) and active degraded modes always listed (rule 10; `TestHonest`)
- [x] Template explanations (no LLM, D13; `internal/explain`)
- [x] Test: no fake secret or trap value seeded in the input appears in any output (`TestNothingLeaks`, `TestObservedEndToEnd`)
- [x] `leurre history`, and events that make a path "observed" (D32; `TestObservedEndToEnd`)

Not done here: `--explain` with a local model (optional in D13).

## M10 — Guard (anti-tampering)

- [x] Heartbeat and notification when the daemon stops answering (D-Bus notification; D15, D33; `TestHeartbeat`, `TestDesktop`)
- [x] SHA-256 fingerprints of hook entries and Leurre config; inotify on agent settings for immediate alerts (L12; `TestHookLost`, `TestRunImmediate`, `TestChangedWhileStopped`). Trap files: their content is fixed by the key (D27), loss or change is reported by M5 and now raises an alert
- [x] Check that Leurre's hook is actually active (managed settings may override; D7; `TestHookLost`, last call in `leurre status`)
- [x] Alert on any Claude Code project or local settings file that sets `disableAllHooks` (it switches off the user-level hook, verified; L19), in watched projects (`TestProjectDisablesHooks`) and in scanned repositories (`TestScanRepo`)

Acceptance: §7 "Hook removed from the settings file" (L1) raises an alert (`TestHookRemovedEndToEnd`).

## M11 — Drift

- [x] Diff between two looks of the daemon: new MCP server, connector, extension, permission, agent version, removed hook, leak path (D34; `TestCompare`, `TestPaths`, `TestVersion`, `TestDriftEndToEnd`)
- [x] Memory files (`CLAUDE.md`, agent memory) fingerprinted; modification = drift alert, content never stored (A7; `TestFingerprints`, `TestDriftEndToEnd`)

## M12 — Hardened mode and installation

- [x] Standard install: hook entries in `~/.claude/settings.json` after explicit confirmation, with diff preview, backup and undo (rule 4, D35; `TestInstallUninstall`, `TestInstallRefused`, `TestApplyUndo`, `FuzzHooks`)
- [x] Hardened mode: `/etc/claude-code/managed-settings.d/50-leurre.json`, dedicated `leurre` user, each step confirmed (D7, D36; `scripts/test-hardened.sh`). `/etc/fuse.conf` is not changed: not needed (D36)
- [x] Never overwrite `managed-settings.json`; never enable `allowManagedHooksOnly` by default
- [x] Structural verification that a fix closes a path (Block 5, D35: `leurre verify`; `TestVerify`, `TestCompare`)

## M13 — Vulnerable lab in CI

- [x] Docker Compose lab, `internal: true` networks, sink container, scripted agent client (`lab/`, `scripts/test-lab.sh`)
- [x] Every v0 row of THREAT_MODEL §7 has a lab scenario or a named test (`scripts/check-lab.py`; drill rows wait for v1). Rows about output, storage and definitions stay Go tests: a container adds nothing to them
- [x] CI job runs the lab; 100% detection is the gate (DESIGN §8)
- [x] Critical false-alert rate measured and published (`lab/README.md`), on calls written for the lab: a measurement on real use is still missing

---

## Audit of December 30, 2026

Checked on branch `fix/hook-false-blocks` (WSL2):

- **Passing**: `scripts/check.sh`; the lab, 25 of 25 scenarios; `scripts/test-hardened.sh`, 0 failures; the 18 fuzz targets, 15 s each.
- **Real installation** (standard mode): the daemon runs, the trap files are served, and the hook refused commands of a real Claude Code session. Warnings shown by `leurre status`: no system keyring (key in a file), no desktop notifications.
- **Seen there**: a command that only writes source code or tests is refused when its text pairs a write with a Claude Code settings path (D25). The lab's false-alert sample does not measure this.
- **Not checked**: the steps of `leurre install` and `uninstall` on this PC, Codex on a real installation, and CI on this branch (not pushed).

Fixed after the audit:

- **Git exemption too wide (D39)**: it let through commands refused before, which could write a settings file or one of Leurre's files (a `GIT_` or `HOME` variable, a redirection or variable in place of the subcommand, `--output` split over two lines). `git` is now exempt only when written out at the start of a simple command (`TestCheckCommand`).
- **Out-of-date documents**: the daemon-failure rules of D38 in DESIGN and the hook rule file, and the last decision number.

## Audit of December 29, 2026

Checked on the code of commit `1729c13` (WSL2, Go 1.27.5):

- **CI**: every job passes (Go 1.25 and stable, lint, `govulncheck`, hardened mode, fuzzing).
- **Hardened mode**: `scripts/test-hardened.sh` passes, 0 failures.
- **Real processes in a throwaway home**: the trap value was refused as is, in base64, hexadecimal, reversed, as a 12-character fragment, in a file write and in an MCP call; a trap value in a response was flagged; the reader of a trap file was linked to Claude Code; the value was in no log, report or data file.
- **Not checked**: `leurre install` on a real desktop session (only its preview was run), and hooks called by a real Claude Code session (last done on December 26, 2026, D36).

Fixed after the audit:

- **False tampering event**: `leurre traps disable` with the daemon running was recorded as tampering. The daemon now reads the registry again when the traps go down: if the user turned them off, the status is "off" and the event `traps_disabled` (`TestTurnedOff`). It still raises an alert, in neutral words, in case an agent did it.
- **Flaky tests on a loaded machine**: `TestHookTiming` stopped at the first overloaded answer; it now tries again for 20 s, and still fails on a machine that is overloaded all that time. `TestServerConcurrentClients` had as many slots as clients, so a slot not yet free gave a correct `busy`; it now has one per call.
- **Messages when the daemon does not answer**: the cause and the advice were mixed in one sentence, and hardened mode named the wrong service (`TestDaemonDownMessages`).
