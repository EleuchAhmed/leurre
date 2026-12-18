---
name: add-ai-definition
description: Add or update the declarative YAML definition of an AI agent (definitions/<agent>.yaml) with its anonymized sample configs and golden test data in testdata/<agent>/<version>/. Use when supporting a new agent, a new agent version, or a new config location or format.
argument-hint: <agent> [version]
---

# Add an AI definition

Definitions are Leurre's main contribution path (D10). They must be purely declarative and backed by real sample data.

## Steps
1. **Scope check.** v0 covers Claude Code and Codex (config reading). Cursor, desktop apps and AI browsers are out of v0: ask the user before starting one.
2. **Verify the facts first.** For every location, format and field you will encode (settings files and precedence, MCP server config, permissions, hooks, sandbox flags), check it with `/verify-agent-behavior` unless `docs/DECISIONS.md` "Verifications performed" already covers it for this version.
3. **Read the existing loader** in `internal/definitions/` and an existing `definitions/*.yaml` if there is one, and follow the same schema. If the schema cannot express what you need without expressions or code, stop: that requires a new decision (`/new-decision`, CEL is the planned path).
4. **Write `definitions/<agent>.yaml`**: config locations per OS (Linux first; macOS read-only), file formats, where MCP servers / permissions / hooks / sandbox settings are found, process signatures, the versions covered.
5. **Add test data in `testdata/<agent>/<version>/`**:
   - `home/…`: a realistic, anonymized home layout with the agent's config files (user, project and managed levels where they exist);
   - fake credentials only, each line marked `leurre:fake-secret`; no real usernames, emails or hostnames;
   - `expected.json`: the expected collector output (masked secrets, trifecta classification, scopes);
   - `SOURCE.md`: agent version, date, and where the format comes from (docs URL or a real install).
6. **Golden test**: a table test that loads the definition, runs the collector on `home/` and compares with `expected.json`. Add the sample files as seeds of the collector's fuzz target. Delegate to the `test-engineer` agent if useful.
7. Run `/verify`.

## Report
The definition, the versions covered, which facts were verified (with sources), and anything left uncertain.
