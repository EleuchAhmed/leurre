---
name: implement
description: Implement a Leurre v0 milestone or feature end to end - read the roadmap entry and the design/decisions it cites, plan small verifiable steps, write tests first, implement, review, update the threat model if needed, verify, tick the roadmap and commit. Use when the user asks to build, implement or continue a milestone (M1, M2...) or a v0 feature.
argument-hint: <milestone id or feature>
---

# Implement a milestone or feature

This is the "How to work" section of `CLAUDE.md` as a procedure. Other skills do their own steps; call them, do not redo them by hand.

## 1. Scope
- Find the milestone in `docs/ROADMAP_V0.md` (no argument → the first milestone with unchecked items, and its first unchecked item). If the request is not in the roadmap, check it against the v0 scope in `CLAUDE.md`. Drills, MCP proxy, eBPF, macOS beyond config reading, Windows, Cursor and GUI are **out of v0**: stop and ask.
- Check the milestone's "Depends on" line: if a dependency is not done, say so and propose doing it first.

## 2. Read before planning
- The `docs/DESIGN.md` sections, `docs/DECISIONS.md` entries and `docs/THREAT_MODEL.md` IDs listed for the milestone. Read them in full, not just the summary.
- The `.claude/rules/*.md` files whose paths match the packages you will touch.
- The existing code of those packages and of their callers. Search for helpers before writing new ones.
- If a third-party agent behavior is needed and not in "Verifications performed": `/verify-agent-behavior` first.
- If a decision is wrong, impossible, or missing (a choice D1–D22 do not cover): `/new-decision`. Never silently work around one. A new dependency always goes through `/new-decision` **and** the user.

## 3. Plan
Write a short plan: the acceptance criteria of the milestone, then steps that each end in something verifiable (a passing test). Keep each step small enough for one Conventional Commit. For a large milestone, confirm the plan with the user before coding.

## 4. Build, test first
For each step:
- Write the failing tests first: table-driven, `t.TempDir()` fake homes, no network. Fake secrets/trap values carry `leurre:fake-secret`.
- A new input format or external input → `/new-parser` (limits, symlink confinement, masking, fuzz target).
- A new agent definition → `/add-ai-definition`.
- Implement the smallest code that passes; run `go test -race ./internal/<pkg>/...` while iterating.
- The hook path (`cmd/leurre`, `internal/intercept`, `internal/ipc`) needs a benchmark or timing test for the 200 ms budget (D4).
- The `test-engineer` agent can write the test, fuzz and golden-file parts in parallel with you; give it the package and the acceptance criteria.

## 5. Review
- Run `/review-change` on the change, and fix every confirmed finding (or explain why it is not one).
- New attack surface (input, write location, IPC message, privilege, external call, agent) → `/threat-model-update`, including a §7 CI scenario.

## 6. Done
- `/verify` must print `RESULT: PASS`. For parsers, the short fuzz run too.
- Tick the items you finished in `docs/ROADMAP_V0.md` (`- [x]`). Never tick an item whose acceptance test does not exist or does not pass. If you learned that an item was wrong, fix the roadmap text in the same change and say so.
- `/commit`.

## Report
What was built (per acceptance criterion: test that proves it), what was reviewed and fixed, threat model/decision changes, roadmap items ticked, what remains in the milestone, and anything uncertain or skipped. Say it plainly if something failed.
