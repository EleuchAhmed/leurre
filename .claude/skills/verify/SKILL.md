---
name: verify
description: Run Leurre's full "done" gate (gofmt, CGO_ENABLED=0 build, vet, go test -race, golangci-lint, govulncheck, dependency allowlist, secret scan) and explain any failure. Use before saying any coding task is finished, before a commit, or when the user asks whether the code passes.
---

# Verify

The CLAUDE.md rule: a task is done only when build, `-race` tests, lint and `govulncheck` pass. `scripts/check.sh` runs all of them plus the project's own checks.

## Steps
1. Run `scripts/check.sh` (add `--quick` only if there is no network; then say govulncheck was skipped).
2. If the change touched a parser (`internal/collectors`, `internal/definitions`, `internal/intercept`), also run `FUZZTIME=15s scripts/fuzz.sh ./internal/<pkg>/...`.
3. For each `FAIL` step, read its output and fix the cause:
   - **gofmt**: run `gofmt -w` on the listed files.
   - **build / vet / test -race**: fix the code. Never skip, delete or weaken a test to get green; if a test is wrong, say why before changing it.
   - **golangci-lint**: fix the finding. `depguard` → the import is not allowed (rule 9: use `/new-decision`, ask the user). `forbidigo` → an HTTP server or a raw print (rules 1–3). Add a `//nolint:<linter> // reason` only with a real justification, and tell the user.
   - **govulncheck**: upgrade the affected module within the allowed list, or report the vulnerability if no fix exists.
   - **check-deps**: go.mod, the CLAUDE.md list, depguard and the DECISIONS.md table disagree. The DECISIONS.md table is the source of truth.
   - **check-secrets**: something looks like a real credential. If it is a fake trap fixture, add `leurre:fake-secret` on that line. If it might be real, remove it and tell the user immediately.
4. Rerun until `RESULT: PASS`.

## Report
Paste the summary block (the `PASS`/`FAIL` lines). If anything is still failing, or a step was skipped, say so plainly; never claim the task is done in that case.
