# Leurre

**Can your AIs leak your secrets? Leurre proves it, then stands guard.**

> ⚠️ **Status: early v0, Linux only.** The scan, the traps, the Claude Code hook, the guard and hardened mode work and are tested. There is no packaged release yet: you build Leurre from source. Codex is scanned but not protected by a hook. Drills are not implemented yet.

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

Features marked *(planned)* do not exist yet.

| | Feature | In practice |
|---|---|---|
| 🗺️ | **Leak path map** | Inventories your AIs, MCP servers, connectors and permissions, then computes complete paths, including across several AIs. |
| 🪤 | **Traps** | Plants believable fake secrets. If they are read or sent, you know, along with the program responsible. |
| 🛑 | **Interception** (Claude Code) | Spots a trap value in a tool call, such as a command or a URL, **before** it runs, and blocks it. Also checks responses. |
| 🎯 | **Dry-run drill** *(planned, v1)* | Simulates an injection against your AIs, without executing anything, and measures a compliance rate. |
| 🔧 | **Fix** | Suggests what to cut, then `leurre verify` checks whether the path is really closed. You make the change yourself. |
| 👁️ | **Guard** | Alerts when a new path appears, or when something tries to disable Leurre. |

## Try it

You need Linux and Go 1.25 or later. The installation uses systemd user services, and trap files use FUSE (`fusermount3`).

```bash
git clone https://github.com/EleuchAhmed/leurre.git
cd leurre
CGO_ENABLED=0 go build -o leurre ./cmd/leurre
./leurre scan        # reads configurations only: changes, starts and sends nothing
```

To turn on the protection, put the binary in a permanent place first:

```bash
install -D -m 755 leurre ~/.local/bin/leurre
~/.local/bin/leurre install --dry-run   # shows the changes and stops
~/.local/bin/leurre install             # asks before each change
~/.local/bin/leurre traps enable        # places the trap files, after confirmation
systemctl --user restart leurre         # the daemon serves them from its next start
~/.local/bin/leurre status              # "files: on" and "hook: on" are what you want
```

Undo with `leurre traps disable`, then `leurre uninstall`.

In this standard mode, a manipulated AI can still switch Leurre off: Leurre tries to detect it, but cannot prevent it. **Hardened mode** runs the daemon as a separate system user, out of the AI's reach:

```bash
sudo install -o root -g root -m 755 leurre /usr/local/bin/leurre
sudo /usr/local/bin/leurre install --hardened
```

If standard mode is already installed, uninstall it first.

## Example

Part of a `leurre scan` of the sample configurations in `testdata/`:

```
2 agent(s) detected: Claude Code, Codex

LEAK PATHS

  HIGH · possible · no click needed · score 0.50 · 429e87c510d2
    where: any directory
    untrusted content  Claude Code: Bash (runs on its own; allowed: curl, npm run)
                       also: WebSearch, WebFetch, mcp:demo, project files
    private data       Claude Code: Bash (runs on its own; sandboxed, usual credential directories hidden)
                       also: Read, mcp:demo, project files, mcp:files
    way out            Claude Code: Bash (runs on its own; allowed: curl, npm run)
                       also: WebFetch, image in a response, mcp:demo
    cut: Removing one element is enough, on every channel listed for it. Start with the way out: remove the permission rules for curl, npm run.
```

The full output also lists what Leurre could not see. Use `--format markdown` for a version to share, with names replaced. JSON and SARIF are available too.

## Principles

- **Read-only by default.** Nothing is changed without your approval.
- **Nothing leaves your PC** without explicit opt-in.
- **No admin rights** by default. An optional **hardened mode**, installed with `sudo`, prevents a manipulated AI from disabling Leurre.
- **No real secret stored**, no transcript kept.
- **Drills will have no real effect** *(planned)*.
- **Honest results**: blind spots shown, rates with a margin of error, "possible" distinct from "observed".
- **Checks are done by deterministic code.** No AI takes part in a decision.

## What Leurre does not do

- It is not an antivirus or an EDR.
- It cannot see AIs that run only in the cloud, only their local configuration.
- It does not protect against malware already installed.
- It does not recognize a trap value hidden with an encoding it does not know.
- It does not stop a command that reads a trap without naming it and sends it at once: it reports it.
- It does not guarantee the absence of leaks: it reduces and measures the risk.

## Roadmap

- **v0**: map, traps, hook interception (Claude Code), guard, hardened mode. Linux. *Built, and checked in CI by an [attack lab](lab/README.md).*
- **v1**: dry-run drills (Claude Code, Codex), local MCP proxy. Linux and macOS.
- **v2**: desktop apps, AI browsers, Windows, GUI.

## Contributing

The most useful contribution at first: **AI definitions** (`definitions/*.yaml`), one per tool, with sample configurations. Read [`docs/DESIGN.md`](docs/DESIGN.md) (design), [`docs/DECISIONS.md`](docs/DECISIONS.md) (technical choices) and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) (threat model) first.

To report a vulnerability: see [`SECURITY.md`](SECURITY.md). Do not post vulnerabilities in an issue.

## License

Apache-2.0. Future eBPF programs will be licensed "Dual BSD/GPL", as required by the Linux kernel.
