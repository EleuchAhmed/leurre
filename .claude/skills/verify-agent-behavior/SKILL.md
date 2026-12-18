---
name: verify-agent-behavior
description: Verify an uncertain behavior of a third-party AI agent (Claude Code, Codex) - hook payloads, settings locations and precedence, sandbox, CLI flags - against official sources, then record the result in docs/DECISIONS.md. Use before encoding any such behavior in code or definitions, as CLAUDE.md requires.
argument-hint: <agent> <question>
---

# Verify agent behavior

CLAUDE.md: "If a third-party agent behavior (Claude Code, Codex) is uncertain, verify it with a test or in its documentation, then record the result in `docs/DECISIONS.md`."

## Steps
1. Check `docs/DECISIONS.md` ("Verifications performed" and "Still open"). If the point is already verified for the relevant agent version, cite it and stop.
2. Phrase precise questions (e.g. "Which fields does the Claude Code `PreToolUse` hook input contain for an MCP tool call, in version X?").
3. Dispatch the **`agent-behavior-researcher`** agent with those questions. It returns a sourced verdict table.
4. If the docs are unclear and a **real test** can settle it, propose the exact test to the user (commands, in a throwaway directory with a temporary `HOME`; never against the user's real agent settings). Run it only with their approval, because it executes a third-party agent.
5. Record the result in `docs/DECISIONS.md`:
   - add a row to "Verifications performed" (point, result with version and source, effect), and update the date in that section's heading if needed;
   - remove the item from "Still open" if it is settled, or add it there if it is not;
   - if the result contradicts a decision, do not patch around it: run `/new-decision`.
6. If the result changes a rules file or a definition, update it in the same change.

## Report
The verdict, the sources, the agent version, and what was updated.
