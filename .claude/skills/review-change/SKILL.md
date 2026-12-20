---
name: review-change
description: Review the current Leurre change with the project's reviewers in parallel - security-reviewer (sensitive packages, hooks, scripts), go-reviewer (all Go code) and, for error-handling-heavy diffs, pr-review-toolkit's silent-failure-hunter - then merge, deduplicate and rank their findings. Read-only. Use after implementing something and before /verify and /commit.
argument-hint: "[git range | files]  (default: uncommitted changes, else the branch vs main)"
---

# Review a change

## 1. Find the change
- Argument given → use that range or those files.
- Else: uncommitted changes (`git diff HEAD --stat`, plus untracked files from `git status --porcelain`).
- Else: the branch against main (`git diff main...HEAD --stat`).
- Nothing changed → say so and stop.

## 2. Pick reviewers
| Reviewer | When |
|---|---|
| `security-reviewer` | The change touches `internal/{match,traps,intercept,ipc,guard,store,report,collectors,fixes,drift}`, `cmd/leurre`, `definitions/`, `.claude/hooks/`, `scripts/`, `.github/`, `.golangci.yml` or `go.mod`. When in doubt, include it. |
| `go-reviewer` | Any `.go` file changed. |
| `pr-review-toolkit:silent-failure-hunter` | The diff adds or changes error handling, fallbacks or fail-open/fail-closed logic (D4), or defaults on error. Skip if the plugin is not installed and say so. |
| `pr-review-toolkit:pr-test-analyzer` | Many tests were added or changed, or production code changed with few tests. |

Docs-only changes: no agents; check them yourself against `.claude/rules/docs.md`.

## 3. Run them in parallel
Launch the chosen agents **in one message**. Give each:
- the exact range or file list, and the commands to see it (`git diff …`);
- one sentence on the intent of the change and the milestone/D-entries it implements;
- the instruction to return findings as `file:line`, severity, rule/D/threat ID, failure scenario and minimal fix, and **never to quote a secret or trap value**.

## 4. Merge
- Deduplicate findings that point at the same `file:line` and problem; keep the clearest one and note which reviewers agreed.
- **Verify each finding yourself** by reading the code: drop anything that is wrong and say why, in one line.
- Rank: critical / high (security rules, D4 fail behavior, data races, rule 1–2 leaks) → medium → low/nit.

## Report
A table: severity, `file:line`, finding, source reviewer(s), suggested fix. Then "Dropped" (finding + reason) and "Threat model updates suggested". Do not edit files here: fixing is the caller's job (`/implement`, or the user).
