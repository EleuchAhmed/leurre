---
paths:
  - "definitions/**"
  - "testdata/**"
---

# AI definitions and test data (D10)

- One YAML file per AI in `definitions/<agent>.yaml` (e.g. `claude-code.yaml`, `codex.yaml`).
- **Purely declarative**: config locations per OS, file format, where MCP servers, permissions, hooks and sandbox settings live, process signatures. **No expressions, no templates, no code** in v0. If conditions become unavoidable, that is a new decision (CEL is the planned path), not an ad-hoc field.
- Every definition has golden tests: real sample configs in `testdata/<agent>/<version>/` (a realistic home directory layout) and the expected collector output in `testdata/<agent>/<version>/expected.json`.
- Sample configs are **anonymized**: no real tokens, no real usernames, emails or hostnames. Any fake credential carries `leurre:fake-secret` on its line.
- Record the agent version and the date the sample was taken in a `testdata/<agent>/<version>/SOURCE.md` (where the format comes from: docs URL or a real install).
- Unknown or uncertain agent behavior → verify it (`/verify-agent-behavior`) before encoding it in a definition.
- v0 agents: Claude Code first, Codex config reading next. Cursor, desktop apps and browsers are out of v0.
