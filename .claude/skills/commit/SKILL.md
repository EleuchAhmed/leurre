---
name: commit
description: Commit Leurre changes as small, focused Conventional Commits after the full gate passed - never on main, never with a real-looking secret, never pushed unless asked. Use when the user asks to commit, or at the end of /implement.
argument-hint: "[message hint]"
---

# Commit

## 1. Preconditions
- The user asked for a commit (directly or through `/implement`). Never commit on your own initiative otherwise.
- `scripts/check.sh` printed `RESULT: PASS` **after the last change**. If not, run `/verify` first. Docs-only changes: `scripts/check-secrets.sh` and `scripts/check-deps.sh` are enough.
- Current branch is not `main`. If it is, create a branch named after the change (`feat/match-fingerprints`, `chore/ci-fuzz`…) with `git switch -c`, and say so.

## 2. Group the changes
Look at `git status` and `git diff`. Split into commits that each do one thing and each build and pass tests on their own, for example: tests + code of one package together; the roadmap tick with the code that completes it; docs and decision entries with the change that needs them, or alone if standalone.

Stage explicit paths (`git add <paths>`), never `git add -A` or `.` blindly. Never stage `.env*`, `*.key`, `*.db`, `.claude/settings.local.json`, build output, or a file you have not read.

## 3. Message
Conventional Commits, English, imperative, ≤ 72-character subject:

```
<type>(<scope>): <what changes>

<why, in a few lines: the milestone, D-entry or threat ID it implements>

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
```

- `type`: `feat`, `fix`, `test`, `docs`, `refactor`, `perf`, `build`, `ci`, `chore`.
- `scope`: the package (`match`, `ipc`, `hook`, `traps`…), `claude` for `.claude/`, `deps`, `lab`, or nothing for repo-wide docs.
- Never put a secret, a trap value, or a path to a real secret store in a message (say "SSH key directory", not the path).
- Use a heredoc for multi-line messages: `git commit -F- <<'EOF' … EOF`.

## 4. After
- `guard_bash.py` checks every commit. If it denies, fix the cause and **never bypass it**:
  - real-looking secret → marker on a fake fixture, or remove a possibly real value and tell the user;
  - gate not passed on this code → run the full `scripts/check.sh` (not `--quick`) and edit nothing before committing. One pass covers several commits, as long as no file changes in between.
- Never `--no-verify`, never `--amend` a commit you did not just create, never rewrite pushed history.
- **Do not push** unless the user asks; never force-push `main`.

## Report
`git log --oneline` of the new commits and the branch name.
