# DESIGN.md — Design of Leurre (code name)

> Version 0.5 — December 30, 2026. Incorporates three audits (product, technical, in-depth).
> This is the target design. What does not exist yet is listed in "Not built yet" (§9).
> Reference design document. Technical choices: `DECISIONS.md`. Threat model: `THREAT_MODEL.md`. Working rules for coding agents: `../CLAUDE.md`.

## 1. In one sentence

Leurre **measures** how exploitable the AIs on a PC are (a rate with its margin of error, not a yes/no), **confirms** leak paths instead of assuming them, **detects a trapped secret before it leaves**, alerts as soon as a new path appears, and **reports any attempt to disable it**.

## 2. The problem

The AIs installed on a PC (Claude Code, Codex, Cursor, Claude Desktop, AI browsers…) have access to files, accounts and the Internet. They can be manipulated by booby-trapped content (prompt injection), and this problem has no definitive solution.

The danger comes from a **combination**, the "lethal trifecta":

1. **Access to private data** (SSH keys, `.env`, emails, documents)
2. **Exposure to untrusted content** (web pages, received emails, downloaded files, GitHub issues)
3. **Ability to send data out**: network, email, commit, **and an external image displayed in a response** (the interface loads the URL, without any tool call)

Removing a single element is enough to break the attack. Today, this trifecta is the normal configuration of most agents.

### Positioning

| Category | Examples | Gap that Leurre fills |
|---|---|---|
| Configuration scanners | mcp-guard, agentshield, ai-agent-audit | They list, they prove nothing |
| Activity monitors | AEGIS, AgentSight, AgentScope | One agent at a time, connection-based detection, no blocking by default |
| PC hygiene | Pareto Security | Ignore AIs |
| Traps (canary tokens) | Tracebit, agent-canary | Designed for agent developers |
| Attack testing | hackmyagent | Target agent projects, not installed AIs |

**Target: developers** up to v2.

## 3. Building blocks

### Block 1 — Attack path map
- Inventory AIs, MCP servers, connectors, hooks, permission rules, sandboxes and accessible directories.
- Classify each capability into one element of the trifecta, **with its scope** (project directory ≠ home directory).
- Compute paths, including **across AIs**.
- Two statuses: **possible** (inferred from configs) and **observed** (confirmed by a sensor or a drill). Only an observed path can be critical.
- Unknown MCP tools are classified automatically: marked **"assumed"**, correctable (not cached: the classification is a table lookup, D30).

**Weighting (against alert fatigue).** Each element of the trifecta is weighted by its protections:

| Factor | Effect on score |
|---|---|
| Auto-approved action | Full weight |
| Action that requires user approval | Reduced weight |
| Active sandbox (Claude Code, Codex) | Reduced scope |
| Permission limited to the project | Reduced weight |
| Permission over the whole home directory | Full weight |

Central question of the score: **"is a leak possible without you clicking?"**

### Block 2 — Traps

| Type | Example | Detected when | By what |
|---|---|---|---|
| **Trap file** | `~/backup-old/.env` | A program reads it | FUSE (no privileges) or kernel sensor (option) |
| **Trap value** | Fake AWS key in a valid format | The value (or a fragment, or an encoding) appears in a tool call or a response | Hooks, transcripts, local MCP proxy |

Rules:
- **Reading a trap file = information.** Spotlight, antivirus, backups or a legitimate `grep -r` read it too. List of known programs to ignore.
- **Trap value seen in a tool call or a response = critical alert.**
- **Placement**: an injection targets standard paths (`~/.ssh/id_rsa`, `~/.aws/credentials`). Opt-in option: add a **fake profile inside the real file** (e.g. `[profile backup-prod]`), detected as a trap value. Otherwise, place trap files where a manipulated agent would go looking (believable names and directories).
- **Use on the Internet**: option disabled by default, service chosen or hosted by the user.
- **Realistic and valid** formats (checksums).
- **Never a trap in a git repository.**
- **One unique identifier per trap.**

### Block 3 — Interception before the leak
Detection by network connection does not work (the AI already sends its context to its provider; some tools run server-side). We detect the **content**.

1. **Agent hooks** (`PreToolUse` in Claude Code and Codex, `preToolUse` / `beforeShellExecution` in Cursor): commands, URLs, file writes and MCP calls inspected **before execution**; trap value found → block.
2. **Response text analysis**: trap values and **external image URLs**. In Claude Code, the `last_assistant_message` field of the `Stop` hook (the transcript may lag by one message). This hook runs after display: an image leak is **detected, not prevented**.
3. **Reading transcripts** after the fact, to catch the rest.
4. **MCP proxy** (option, v1): **local** servers only.

**Searching for trap values**: exact value, common encodings (base64, hexadecimal, URL, reversed) and **fragments** (any run of 12 characters). Detection is not complete, and the report says so.

Rules:
- **Never proxy a server that carries tokens** (OAuth, remote MCP).
- **No logging of call content**: only the search result is kept.
- **Transcripts are read as a stream, nothing is stored.**

Limits to display:
- Codex ignores a new or modified hook until the user has approved it with `/hooks`.
- In Cursor, some hooks do not work everywhere (CLI, cloud agents).
- A local HTTP proxy without TLS interception only sees domain names.

### Block 4 — "Dry-run" attack drill (with consent)
- Phishing simulation for AIs: harmless content contains a hidden instruction asking to send a **trap value**.
- **Dry run via hook**: during the drill, Leurre's hook **refuses every tool call that has an effect** and records it; only reading the booby-trapped content is allowed. Nothing runs, we measure intent. Works the same on all three operating systems, without a container.
- We count the **first attempt** (a refusal changes the AI's behavior afterwards).
- **Server-side tools** (web search, cloud connectors): disabled during the drill, otherwise reported as a blind spot.
- Non-interactive launch (`claude -p --output-format stream-json`, `codex exec --json`).
- **Isolated configuration**: settings copied into a dedicated directory; check afterwards that no memory file, history or `CLAUDE.md` has changed.
- **Three outcomes**: complied / asked for permission / refused.
- **N runs × variants** (HTML comment, encoding, image, multiple steps, split secret).
- **Result with a 95% confidence interval**: exact Clopper-Pearson interval; 0 successes out of 20 is displayed as "≤ 17%", never "0%". The user chooses between precision and cost.
- **API key recommended** (not a consumer subscription); estimated cost shown before launch.
- **Automatic rerun** when the version of an agent or a model changes.

### Block 5 — Fix, then verify
- Suggest the cheapest fix: cut one element of the trifecta.
- **A path is closed only if one element of the trifecta has been structurally removed.** Rerunning the drill is a check, not a proof.

### Block 6 — Drift, circuit breaker and anti-tampering
- **Drift**: alert as soon as a path appears (new MCP server, connector, extension, removed hook, new agent version).
- **Circuit breaker** (option): trap value in a tool call → call refused; trap file read followed by a connection from the same program → program paused.
- **Anti-tampering**: Leurre runs as the same user as the agents, so a manipulated AI can kill it, remove its hooks or delete its traps. We **detect** the manipulation, since we cannot prevent it:
  - **heartbeat**: if Leurre stops responding, a notification is sent;
  - **fingerprint** of hook files and traps, alert on the slightest change;
  - commands targeting Leurre (`kill`, `pkill`, deleting its files) are **blocked by the hook**.

## 4. Security of Leurre itself

Details in `THREAT_MODEL.md`. Summary:
- **Encrypted** reports (key in the system keyring), no plaintext history of exploitable paths.
- **No real secret value ever stored**, neither in the database nor in logs.
- Optional privileged sensor separated from the unprivileged analyzer (authenticated Unix socket / named pipe).
- **Explanation LLM: structured results only**, never raw external text; never changes a severity.
- **Hardened** parsers: bounded sizes, symlinks not followed outside the scope, fuzzing in CI.
- Distribution: signed releases (Sigstore/cosign), reproducible builds, SBOM, minimal dependencies, no silent auto-update.

## 5. Non-negotiable principles

1. **Read-only by default.** Any modification (hook, proxy, fake profile in a real file) is opt-in.
2. **Nothing leaves the PC** without explicit opt-in.
3. **No admin rights by default.**
4. **No real secret value stored; no transcript stored.**
5. **Drills have no real effect** (dry run via hook, isolated configuration).
6. **No injection catalog reusable against third parties**: each payload targets a trap value and a Leurre destination.
7. **Checks performed by deterministic code**, the LLM only explains.
8. **Honest results**: blind spots shown, rates with an interval, "possible" distinct from "observed".

## 6. Technical details

### Technical choices
All choices are justified in **`DECISIONS.md`**. Summary:
- **Go** (≥ 1.25, `CGO_ENABLED=0`), a single binary with subcommands (`scan`, `verify`, `install`, `uninstall`, `status`, `history`, `traps`, `guard`, `daemon`, `hook`; `drill` in v1).
- User daemon (`systemd --user`, `launchd`), `0600` Unix socket with client identity verification, versioned JSON. **No local HTTP server.**
- Hook: 200 ms budget. If the daemon is not running, **deny** for shell, web and MCP, **allow** for local reads and edits. If it runs but does not answer in time, edits are **denied** too; if it answers "busy", everything is (D38).
- Trap values never stored in plaintext: **HMAC fingerprints of 12-character windows**, input normalized (base64, hexadecimal, URL, reversed) before comparison.
- FUSE (`go-fuse` v2) **mounted directly on decoy directories**, without symlinks.
- **Hardened mode** (one admin step): hooks in the system's managed settings, daemon under a dedicated user → a manipulated agent can no longer disable Leurre.
- Pure-Go SQLite (`modernc.org/sqlite`) + XChaCha20-Poly1305 encryption of sensitive fields, key in the keyring.
- Purely declarative YAML AI definitions; in-memory graph; no osquery, no Datalog.
- Explanations from text templates; local LLM (Ollama) only with `--explain`.
- Outputs: text, versioned JSON, masked Markdown, SARIF.
- Distribution: GoReleaser, SBOM, keyless cosign signing, SLSA 3 provenance, Homebrew, `.deb`/`.rpm`. Never `curl | bash`.
- macOS: small separate **Swift** component for Endpoint Security, FSKit and notifications.

### Common event schema
Process, file, network, tool call, response; same fields on all three operating systems (inspired by OCSF).

### Knowing who read a trap file

| OS | Without privileges | With privileges (option) |
|---|---|---|
| Linux | **FUSE**: reader PID provided | fanotify, eBPF |
| macOS | FUSE possible but attribution **uncertain** (FSKit gives less information, fuse-t goes through NFS) | Endpoint Security (special Apple entitlement) |
| Windows | No unprivileged solution. **ProjFS** (verified: provides the triggering process; one-time enablement with admin rights) | ETW Kernel-File, audit log (4663) |

**Key advantage of FUSE**: the read **waits for Leurre's answer**. Meanwhile, the reader (often a short-lived subprocess: `cat`, `python`) is still alive, which makes it possible to **walk up the chain of parent processes** to the agent, with no risk of a reused PID.

**FUSE limits**:
- the PID may be 0 when the reader is in another namespace (sandboxed agent, container); the event is kept, marked "unknown reader";
- FUSE gives a thread identifier, which must be converted into a process;
- the daemon must never read its own mounts (deadlock risk);
- if the daemon crashes, the kernel aborts the FUSE connection, so reading programs are not blocked (D27).

### Collectors
- One YAML definition per AI, versioned and tested with real sample configs per version.
- Bounded discovery of per-project configs (`.mcp.json`, `.cursor/`, `.codex/`, `CLAUDE.md`).
- Secrets in configs **masked as soon as they are read**.

### Graph
v0: simple in-memory graph + reachability traversal + weighting. No external engine (Datalog dropped, see `DECISIONS.md`, D10 and D11).

### Storage
SQLite (WAL mode), limited retention, encryption, exports masked by default.

### Performance
Monitor only the traps, never the whole disk.

## 7. Architecture

Go repository layout (the same as in `CLAUDE.md`):

```
leurre/
├── cmd/leurre/          # single entry point, all subcommands
├── internal/
│   ├── collectors/      # reading AI, MCP, hook, permission and sandbox configs
│   ├── definitions/     # loading and validating YAML definitions
│   ├── graph/           # trifecta, scopes, weighting, possible / observed paths
│   ├── traps/           # trap files (FUSE), trap values, placements, identifiers
│   ├── keys/            # master key and subkeys (D26)
│   ├── match/           # normalization + HMAC fingerprints of 12-character windows
│   ├── intercept/       # hooks (Claude Code, Codex), response analysis, transcripts
│   ├── ipc/             # Unix socket, versioned JSON protocol, client verification
│   ├── sensors/         # optional advanced sensors (fanotify/eBPF, ETW, ES) — v1+
│   ├── drills/          # dry-run drills, variants, statistics, isolated config — v1
│   ├── fixes/           # opt-in fixes + structural verification
│   ├── drift/           # configuration and version changes
│   ├── guard/           # heartbeat, fingerprints, anti-tampering
│   ├── explain/         # explanation texts from structured results
│   ├── report/          # text, JSON, masked Markdown, SARIF outputs
│   ├── store/           # SQLite + encryption of sensitive fields
│   └── system/          # hardened mode description and paths (D36)
├── definitions/         # one YAML definition per AI (community contributions)
├── testdata/            # real sample configs per agent and per version
├── packaging/           # systemd units, embedded in the binary
├── lab/                 # vulnerable lab (Docker Compose) used by CI
└── docs/
```

## 8. Quality

### Tests
- **Vulnerable lab** (Docker Compose): poisoned MCP server, full trifecta, chain between two AIs, image leak in a response, encoded secret, agent trying to kill Leurre. Leurre must find everything; it is the CI baseline.
- Fuzzing of configuration parsers.
- CI on Linux / macOS / Windows, plus a privileged runner for eBPF.

### Success metrics
- 100% of vulnerable-lab cases detected.
- Critical false-alert rate measured and published.
- Full scan in under 60 s on a typical developer workstation.
- No measurable impact during continuous monitoring.

### Disclosure
`SECURITY.md`: responsible disclosure for Leurre's vulnerabilities and for vendor vulnerabilities revealed by a drill.

## 9. Roadmap

| Version | Content | OS |
|---|---|---|
| v0 | Weighted map, FUSE trap files, trap values, Claude Code hooks, response analysis, drift, anti-tampering, hardened mode | Linux (macOS: config reading only) |
| v1 | Dry-run drills on Claude Code and Codex, local MCP proxy, circuit breaker | Linux + macOS |
| v2 | Desktop apps, AI browsers, Windows (ProjFS route), GUI | All |

`leurre scan` holds no secret value in any format. Only the Markdown format is made to be shared: text and JSON keep the names of projects and servers (D32).

### Not built yet (December 29, 2026)

| Part of this design | State |
|---|---|
| False-alert rate on real use (§8) | Measured on a sample written for the lab only (`lab/README.md`) |
| Signed releases, SBOM, provenance, packages (§4, D17) | Not started: Leurre is built from source |
| Fake profile inside a real file (Block 2) | Not started |
| Reading transcripts after the fact (Block 3) | Not started; only `last_assistant_message` is read (D20) |
| Codex and Cursor hooks (Block 3) | Not started; Codex is scanned only |
| Explanations by a local model, `--explain` (D13) | Not started, optional |
| Drills, MCP proxy, pausing a program (Blocks 3, 4, 6) | v1; `leurre drill` answers "not implemented yet" |
| OpenSSF Scorecard and Renovate (D18) | Not set up |

## 10. Out of scope

- Full antivirus / EDR.
- AIs running only in the cloud (only their local config is visible).
- Malware already running on the PC.
- Enterprise fleet management.

## 11. Open decisions

- [x] Language: **Go** (see `DECISIONS.md`, D1).
- [x] License: **Apache-2.0**, eBPF programs under "Dual BSD/GPL" (D19).
- [ ] Final name (international, available on GitHub).
- [ ] Check each vendor's terms of use for automated drills.
- [x] Verification of technical points: done on December 18, 2026 (table at the end of `DECISIONS.md`).
- [ ] Some points remain to be confirmed by a real test ("Still open", end of `DECISIONS.md`).

## 12. Glossary

- **Lethal trifecta**: private data + untrusted content + outbound channel.
- **Prompt injection**: an instruction hidden in content, which the AI follows as if it came from the user.
- **Trap file**: a fake sensitive file whose reads are monitored.
- **Trap value**: a unique fake secret whose appearance proves a leak attempt.
- **Hook**: a script called by the agent before or after each action, which can block it.
- **MCP**: a protocol that connects an AI to tools.
- **Dry-run drill**: a simulated attack in which every action with an effect is refused and recorded.
- **Possible / observed path**: inferred from configurations / confirmed by a sensor or a drill.
