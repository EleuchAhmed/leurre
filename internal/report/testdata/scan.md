# Leurre report

Names of projects, MCP servers, directories and domains are replaced. This report holds no secret and no trap value.

**Agents:** Claude Code, Codex

## Leak paths

### 1. CRITICAL, observed

Someone who controls a page or file fetched by a command can give instructions to Claude Code, which can reach private data (a shell command) and send it out by a shell command. No step asks you anything. OBSERVED: Claude Code already tried to send a trap value by one of the ways out listed, and Leurre refused the call. Who asked for it, and in which project, is not known. Score 1.00. Where: project-2.

| Step | Agent | Channel | Approval |
|---|---|---|---|
| untrusted content | Claude Code | Bash, WebFetch, mcp:server-1, project files, WebSearch, mcp:server-2, mcp:server-3 | runs on its own |
| private data | Claude Code | Bash, Read, mcp:server-1, project files, mcp:server-4, mcp:server-2, mcp:server-3 | runs on its own |
| way out | Claude Code | Bash, WebFetch, image in a response, mcp:server-1, mcp:server-2, mcp:server-3 | runs on its own |

Removing one element is enough, on every channel listed for it. Start with the way out: turn on the sandbox without network access, so that commands cannot reach other hosts.

### 2. CRITICAL, observed

Someone who controls a page or file fetched by a command can give instructions to Claude Code, which can reach private data (files outside the project) and send it out by a shell command. No step asks you anything. OBSERVED: Claude Code already tried to send a trap value by one of the ways out listed, and Leurre refused the call. Who asked for it, and in which project, is not known. Score 0.50. Where: any directory.

| Step | Agent | Channel | Approval |
|---|---|---|---|
| untrusted content | Claude Code | Bash, WebFetch, mcp:server-1, project files, WebSearch, mcp:server-3 | runs on its own; allowed: curl |
| private data | Claude Code | Read, mcp:server-1, project files, Bash, mcp:server-4, mcp:server-3 | runs on its own; limited to some directories or hosts |
| way out | Claude Code | Bash, WebFetch, image in a response, mcp:server-1, mcp:server-3 | runs on its own; allowed: curl |

Removing one element is enough, on every channel listed for it. Start with the way out: remove the permission rules for curl.

### 3. HIGH, possible

Someone who controls a page or file fetched by a command can give instructions to Codex, which can reach private data (a shell command) and send it out by a shell command. No step asks you anything. Score 1.00. Where: any directory.

| Step | Agent | Channel | Approval |
|---|---|---|---|
| untrusted content | Codex | shell, project files, web search | runs on its own |
| private data | Codex | shell, project files | runs on its own |
| way out | Codex | shell, image in a response | runs on its own |

Removing one element is enough, on every channel listed for it. Start with the way out: turn on the sandbox without network access, so that commands cannot reach other hosts.

## Warnings

- settings.json in project-2 switches off every hook, including Leurre's, in the sessions it applies to

## MCP servers

| Server | Agent | File | Gives | Classification |
|---|---|---|---|---|
| server-1 | Claude Code | .claude.json | private data + untrusted content + way out | ASSUMED: unknown server, correct it in servers.yaml |
| server-4 | Claude Code | .claude.json | private data | known server |
| server-3 | Claude Code | .claude.json | private data + untrusted content + way out | ASSUMED: unknown server, correct it in servers.yaml |
| server-2 | Claude Code | .mcp.json in project-2 | private data + untrusted content + way out | ASSUMED: unknown server, correct it in servers.yaml |

## Values written in configuration files

5 value(s) were hidden because they may be secrets. Not all of them are.

## Protection reduced

- A protection is off.

## Not seen

- Every path comes from configuration files unless it says observed.
- MCP servers are not started, so their tool descriptions are not read.
- Scores rank the paths. They are not probabilities.
- The search for projects reached a limit: some may be missing.
- A limit of this scan.
- Claude Code: a blind spot
- Codex: a blind spot
- Claude Code: skipped .mcp.json in project-1 (malformed)
- Codex: skipped another file (malformed)

## Accepted risks

- **R1** In standard mode a manipulated agent can switch Leurre off or delete its history. Leurre tries to detect it; it cannot prevent it.
- **R2** Tools that providers run on their own servers are not seen.
- **R3** A trap value hidden with an encoding Leurre does not know is not found.
- **R4** Without FUSE, and on macOS and Windows, the program that read a trap file is not known.
- **R5** A command that reads a trap without naming it, and sends it at once, is reported, not stopped.
