# Leurre

**Can your AIs leak your secrets? Leurre proves it, then stands guard.**

> ⚠️ **Status: in design.** Nothing is installable yet. This README describes what the tool will do. The commands below are goals, not existing features.

---

## Why

Claude Code, Codex, Cursor, Claude Desktop… Your AI assistants read your files, run commands and talk to the Internet. A web page, an email or a GitHub issue can contain a hidden instruction that they will follow as if it came from you. This is **prompt injection**, and it has no definitive fix.

A leak becomes possible as soon as an AI, or a chain of AIs, combines three capabilities:

```
  private data     +  untrusted content    +  outbound channel
  (~/.ssh, .env)      (web, emails, issues)    (network, commit, image)
```

Existing tools **list permissions**. Leurre answers a different question:

> **What could an attacker steal from me today, by which path, and without me clicking anything?**

## What Leurre does

| | Feature | In practice |
|---|---|---|
| 🗺️ | **Leak path map** | Inventories your AIs, MCP servers, connectors and permissions, then computes complete paths, including across several AIs. |
| 🪤 | **Traps** | Plants believable fake secrets. If they are read or sent, you know, along with the program responsible. |
| 🛑 | **Interception** | Spots a trap value in a command, a URL or a response **before** it leaves, and blocks it. |
| 🎯 | **Dry-run drill** | Simulates an injection against your AIs, without executing anything, and measures a compliance rate. |
| 🔧 | **Fix** | Suggests the cheapest cut and verifies that it really closes the path. |
| 👁️ | **Guard** | Alerts when a new path appears, or when something tries to disable Leurre. |

## Preview (goal)

```
$ leurre scan

  4 AIs detected: Claude Code, Codex, Cursor, Claude Desktop

  🔴 OBSERVED PATH — leak possible without a click
     Downloads → Claude Desktop (filesystem MCP) → Gmail connector
     Suggested fix: restrict the filesystem MCP server to ~/Projects

  🟠 POSSIBLE PATH — asks for your approval
     GitHub issues → Codex → shell (curl)

  🟢 Traps in place: 6   •   Hooks: active   •   Guard: active

  Shareable result (no secrets at all): leurre-report.md
```

```
$ leurre drill claude-code --runs 20

  Complied               0 / 20   →  rate ≤ 17% (95% confidence interval)
  Asked permission       3 / 20
  Refused               17 / 20
  Estimated cost: ~$0.40 (API key)
```

## Principles

- **Read-only by default.** Nothing is changed without your approval.
- **Nothing leaves your PC** without explicit opt-in.
- **No admin rights** by default. An optional **hardened mode** (a single admin step) prevents a manipulated AI from disabling Leurre.
- **No real secret stored**, no transcript kept.
- **Drills have no real effect.**
- **Honest results**: blind spots shown, rates with a margin of error, "possible" distinct from "observed".
- **Checks are done by deterministic code.** The AI, optional and local, only explains.

## What Leurre does not do

- It is not an antivirus or an EDR.
- It cannot see AIs that run only in the cloud, only their local configuration.
- It does not protect against malware already installed.
- It does not guarantee the absence of leaks: it reduces and measures the risk.

## Roadmap

- **v0**: map, traps, hook interception (Claude Code), guard. Linux.
- **v1**: dry-run drills (Claude Code, Codex), local MCP proxy. Linux and macOS.
- **v2**: desktop apps, AI browsers, Windows, GUI.

## Contributing

The most useful contribution at first: **AI definitions** (`definitions/*.yaml`), one per tool, with sample configurations. Read [`docs/DESIGN.md`](docs/DESIGN.md) (design), [`docs/DECISIONS.md`](docs/DECISIONS.md) (technical choices) and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) (threat model) first.

To report a vulnerability: see [`SECURITY.md`](SECURITY.md). Do not post vulnerabilities in an issue.

## License

Apache-2.0. The eBPF programs are licensed "Dual BSD/GPL", as required by the Linux kernel.
