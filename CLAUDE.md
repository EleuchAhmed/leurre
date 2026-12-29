# CLAUDE.md

Leurre is an open-source security tool, written in Go, that measures how easily the AIs on a PC can leak secrets, sets traps, and blocks a trapped value before it gets out.

## Where to find what

| Need | File |
|---|---|
| What we are building and why | `docs/DESIGN.md` |
| Justified technical choices (D1 to D36) and allowed dependencies | `docs/DECISIONS.md` |
| Threats, countermeasures, test scenarios | `docs/THREAT_MODEL.md` |
| v0 milestones, order and acceptance criteria | `docs/ROADMAP_V0.md` |
| Public overview | `README.md` |

Read the section of `docs/DESIGN.md` and the decisions in `docs/DECISIONS.md` that relate to your task **before** planning.

## Current phase: v0, Linux only

v0 scope: weighted map of leak paths, FUSE trap files, trap values, Claude Code hooks (`PreToolUse`, `Stop`), response analysis, drift, anti-tampering, hardened mode.
**Out of v0**: drills, MCP proxy, eBPF, macOS (except reading configs), Windows, Cursor, GUI. Do not start any of these unless asked.

## Non-negotiable rules (security)

1. **Never a real secret value** in a log, an error, the database, a report or a test. Mask as soon as a config is read.
2. **Never a trap value in plaintext** outside the traps themselves: HMAC fingerprints only (D5).
3. **No HTTP server**, not even local. Communication only over a `0600` Unix socket with client verification (D3).
4. **Read-only by default.** Any write outside Leurre's own directory (hooks, settings, fake profiles) requires explicit user confirmation.
5. **No data leaves the PC.** No telemetry, no network calls except through an explicit option.
6. **Content that is read is hostile** (configs, MCP descriptions, transcripts): bounded sizes, symlinks not followed outside the scope, never executed, never sent to an LLM.
7. **The daemon never reads its own FUSE mounts** (deadlock risk, D6).
8. **Deterministic checks.** No LLM in decisions; LLM explanations are optional (D13).
9. **No new dependency** without an entry in `docs/DECISIONS.md`. Allowed list at the end of this file.
10. **Honest results**: show blind spots, distinguish "possible" from "observed", never a 0% rate without an interval.

If a request conflicts with these rules, stop and flag it.

## Repository layout

```
cmd/leurre/          single entry point (scan, verify, install, uninstall, status, history, traps, guard, daemon, hook; drill is a v1 stub)
internal/collectors  config reading
internal/definitions YAML definition loading
internal/graph       trifecta, weighting, paths
internal/traps       trap files (FUSE) and trap values
internal/keys        master key (keyring or 0600 file) and subkeys
internal/match       normalization + HMAC fingerprints
internal/intercept   hooks and response analysis
internal/ipc         Unix socket + versioned JSON protocol
internal/guard       heartbeat, fingerprints, anti-tampering
internal/drift       change monitoring
internal/fixes       opt-in fixes
internal/explain     explanation texts
internal/report      text, JSON, masked Markdown, SARIF
internal/store       SQLite + encryption
internal/system      hardened mode description and paths (D36)
definitions/         one YAML definition per AI, embedded in the binary
testdata/            real sample configs, per agent and per version
packaging/           systemd units, embedded in the binary
lab/                 vulnerable lab (Docker Compose), run by scripts/test-lab.sh
```

All code lives in `internal/`; no public package until the API is stable.

## Dev environment (D22)

Development happens on Linux: WSL Ubuntu, repo at `~/leurre`. Toolchain under `$HOME` (Go in `~/.local/go`, tools in `~/go/bin`), installed by `scripts/setup-dev.sh` (idempotent, no sudo, checksum-verified Go download).

## Commands

```bash
scripts/check.sh                 # THE gate (a full pass unlocks commits of code): gofmt, build (CGO_ENABLED=0), vet, test -race, golangci-lint, govulncheck, check-deps, check-secrets
scripts/check.sh --quick         # same without govulncheck (offline)
scripts/fuzz.sh [./internal/x/...]   # every Fuzz* target, FUZZTIME=30s each
scripts/check-deps.sh            # go.mod ⊆ DECISIONS.md allowed table; CLAUDE.md and depguard lists in sync
scripts/check-secrets.sh         # no real-looking credentials; fake fixtures carry `leurre:fake-secret` (--staged: index only)
scripts/check-lab.py             # THREAT_MODEL §7 rows, lab scenarios and tests in step (part of check.sh)
scripts/test-lab.sh [name]       # vulnerable lab: every attack must be detected (Docker)
scripts/test-hardened.sh         # hardened mode in a container with systemd (Docker)
scripts/test-claude-hooks.sh     # unit tests of .claude/hooks/ (part of check.sh)
go test -race ./internal/match/...   # single package while iterating
```

Before declaring a task done: `scripts/check.sh` prints `RESULT: PASS` (build, tests with `-race`, lint and `govulncheck` all pass). Use the `/verify` skill.

## Code conventions

- Go ≥ 1.25, `CGO_ENABLED=0`, `gofmt`.
- **Code, identifiers, comments, commit messages and documentation in English.**
- Errors wrapped with `fmt.Errorf("...: %w", err)`; no `panic` outside initialization.
- `context.Context` as the first parameter of any function that does I/O.
- Table-driven tests; every parser has a fuzz test; every YAML definition has a golden file in `testdata/`.
- The `hook` subcommand must stay lightweight: fast startup, total budget of 200 ms, behavior when the daemon is absent defined by D4.
- Small, focused commits, Conventional Commits format (`feat:`, `fix:`, `test:`…).

## How to work

- Plan before coding; split into verifiable steps.
- If a decision in `docs/DECISIONS.md` turns out to be wrong or impossible: do not silently work around it. Propose a new entry that supersedes it.
- If a third-party agent behavior (Claude Code, Codex) is uncertain, verify it with a test or in its documentation, then record the result in `docs/DECISIONS.md`.
- Update `docs/THREAT_MODEL.md` when a feature adds attack surface.

## Claude tooling (`.claude/`)

Enforced automatically:
- **Hooks** (unit-tested by `scripts/test-claude-hooks.sh`):
  - Bash commands that add, install or run a non-allowed Go module, run a download directly (`curl | sh`, `bash <(curl …)`), or touch real secret stores (`~/.ssh`, `~/.aws`, agent credentials, `.env`…) are denied. A command that merely *names* such a path is denied too (commit messages are fine): use the Edit tool for docs.
  - `git commit` is denied on `main`, with `--no-verify`, if the content looks like a real credential, or if it includes code and `scripts/check.sh` has not passed on the working tree exactly as it is. `git push` always asks the user.
  - Every edited `.go` file is gofmt-ed, and every edited file is secret-scanned.
  - At session start, the branch and the next roadmap milestone are shown.
- **Lint** (`.golangci.yml`): depguard (allowed modules only; no `os/exec`/network in collectors), forbidigo (no HTTP server, no raw prints), gosec, errorlint, noctx.
- **Rules** (`.claude/rules/*.md`): loaded when you touch matching paths. They cover:
  - Go conventions, secrets and traps (D5), the hook hot path (D4), FUSE (D6), parsers (rule 6) and definitions (D10);
  - store (D8), graph and reports (rule 10), guard/drift/fixes (rule 4), the lab, and docs.

Skills: use them, do not redo their steps by hand.

| Skill | When |
|---|---|
| `/implement` | Build a roadmap milestone or v0 feature end to end (it calls the skills below) |
| `/review-change` | After a change: security, Go and error-handling reviewers in parallel |
| `/verify` | Before saying any task is done |
| `/commit` | Small Conventional Commits after `/verify`, never on `main`, never pushed unless asked |
| `/new-decision` | A decision is wrong, a new choice is needed, or a new dependency is wanted |
| `/new-parser` | Code starts reading a new format or external input |
| `/add-ai-definition` | Supporting a new agent or agent version |
| `/threat-model-update` | A feature adds attack surface |
| `/verify-agent-behavior` | Claude Code or Codex behavior is uncertain |
| `/security-audit` | User-invoked deep audit (before a release) with the `claude-security` plugin |

Subagents:
- `security-reviewer`: after any change in match, traps, intercept, ipc, guard, store, report or collectors.
- `go-reviewer`: before a commit.
- `test-engineer`: tests, fuzz targets, golden data, lab scenarios.
- `agent-behavior-researcher`: sourced verdicts on third-party agent behavior.

Plugins (from `claude-plugins-official`): `gopls-lsp` for code intelligence, `security-guidance` for edit warnings and diff/commit review, `claude-md-management` (`/revise-claude-md`) to keep this file accurate, `pr-review-toolkit` (used by `/review-change`), `claude-security` (used by `/security-audit`).

## Allowed dependencies (v0)

`github.com/hanwen/go-fuse/v2`, `modernc.org/sqlite`, `golang.org/x/crypto`, `golang.org/x/sys`, `github.com/zalando/go-keyring`, `github.com/tailscale/hujson`, `github.com/pelletier/go-toml/v2`, `go.yaml.in/yaml/v4`, `github.com/spf13/cobra`, `github.com/godbus/dbus/v5`.
