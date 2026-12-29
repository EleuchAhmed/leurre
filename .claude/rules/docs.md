---
paths:
  - "docs/**"
  - "README.md"
  - "SECURITY.md"
---

# Documentation rules

- Documentation is in English.
- `docs/DECISIONS.md`: every entry follows **context → decision → reasons → rejected alternatives → consequences**. A decision is never edited to mean something else: a new entry `D<n+1>` explicitly **supersedes** it, and the old entry gets a one-line "Superseded by D<n+1>" note. Use `/new-decision`.
- The "List of allowed dependencies" table in `docs/DECISIONS.md` is the **source of truth** for dependencies. The list at the end of `CLAUDE.md` and the depguard list in `.golangci.yml` must match it (`scripts/check-deps.sh`).
- `docs/THREAT_MODEL.md`: IDs (H, B, M, A, L, R) are stable. Never renumber; append new IDs. A new feature that adds attack surface adds or updates rows **and** a CI scenario in §7. Use `/threat-model-update`.
- Verified third-party behavior goes in the "Verifications performed" table of `DECISIONS.md` with the date and source. Unverified points go in "Still open".
- Honest results (rule 10) apply to docs too: distinguish "possible" from "observed", state blind spots, never claim a 0% rate without an interval.
- The README describes goals as goals until they ship: mark them *(planned)*.
- Never document `curl | bash` installs (D17).
