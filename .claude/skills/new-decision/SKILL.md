---
name: new-decision
description: Add or supersede a technical decision (D-entry) in docs/DECISIONS.md, including adding a new dependency to the allowed list. Use when a decision turns out wrong or impossible, when a new technical choice is needed, or before importing any module not on the allowed list (rule 9).
---

# New decision

Decisions change only through a new entry. Never silently work around one, never rewrite an old one to mean something else.

## Steps
1. Read `docs/DECISIONS.md` fully. Find the next free number (`D<n+1>`) and any entry this one supersedes.
2. **Stop and ask the user** before writing if the decision adds a dependency, relaxes a non-negotiable rule from CLAUDE.md, or widens what Leurre can write, send or execute. Present the options with a recommendation. Rules 1–10 are not changed by a decision entry: flag any conflict instead.
3. Write the entry in the established format, placed after the last D-entry:

   ```markdown
   ## D<n> — <short title>

   **Context.** Why a choice is needed now (what failed, what was verified).

   **Decision.** What we do, precisely.

   **Reasons.** Bullet list.

   **Rejected alternatives.** Each with the reason.

   **Consequences.** What changes in code, docs, threat model, tests. If it supersedes: "Supersedes D<k>."
   ```

4. If it supersedes `D<k>`, add one line at the top of D<k>: `> **Superseded by D<n>** (<date>).`
5. **If it adds a dependency**, update all three lists in the same change, then run `scripts/check-deps.sh`:
   - the "List of allowed dependencies" table in `docs/DECISIONS.md` (the source of truth);
   - the "Allowed dependencies (v0)" line at the end of `CLAUDE.md`;
   - the `# BEGIN allowed-deps` … `# END allowed-deps` block in `.golangci.yml`.
   Justify the dependency: maintenance status, license compatible with Apache-2.0, cgo-free, transitive dependency count, and why the standard library is not enough.
6. If the decision adds attack surface, run `/threat-model-update` too.
7. If it changes something a Claude rules file states (`.claude/rules/*.md`), update that file in the same change.
8. Run `scripts/check-deps.sh` (and `/verify` if code changed).

## Report
The new entry number and title, what it supersedes, and every file touched.
