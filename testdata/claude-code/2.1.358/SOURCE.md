# Source

Claude Code 2.1.358, December 24, 2026.

- `.claude.json` and `.mcp.json`: shape taken from files written by a real
  Claude Code 2.1.358 (`claude mcp add` at the three scopes, in a throwaway
  home directory), then extended by hand.
- `settings.json`, `settings.local.json`, managed settings: written by hand
  from the settings, permissions, hooks and sandboxing references at
  code.claude.com/docs (checked the same day).

`home/` stands for `/home/user`, `system/` for `/`. Tests replace `/home/user`
by a temporary directory. Every fake credential contains `leurre:fake-secret`,
so a test can check that none reaches the output.
