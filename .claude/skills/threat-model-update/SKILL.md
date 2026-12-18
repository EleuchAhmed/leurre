---
name: threat-model-update
description: Update docs/THREAT_MODEL.md when a feature adds or changes attack surface in Leurre (new input source, new write location, new IPC message, new privilege, new external call, new agent support). Adds threat rows, countermeasures, accepted risks and a matching CI lab scenario. Use as part of any such feature, as CLAUDE.md requires.
---

# Threat model update

## Steps
1. Read `docs/THREAT_MODEL.md` fully, and the change (diff or design) that triggers the update.
2. Ask: what can **M1–M6** now do that they could not before? Walk through:
   - new **inputs** (files, payloads, messages): can they crash, confuse or exploit Leurre (L4)?
   - new **outputs or writes**: can they leak a real secret (L5) or a trap value (D5)?
   - new **trust paths**: socket messages, privileged components, external services (L7, rule 5)?
   - new ways for a manipulated agent (M3) to **disable or blind** Leurre (L1, L12)?
   - new **false-alert** sources (L6)?
3. For each new threat, **append** a row (never renumber existing IDs):
   - threats to the user → Part A, next `A<n>`: threat, example, what Leurre does, residual risk;
   - threats to Leurre → Part B, next `L<n>`: threat, actor, impact, countermeasure, residual risk.
   Update existing rows if the change alters their countermeasure or residual risk.
4. If a residual risk is knowingly accepted, add it to §6 as the next `R<n>`, and make sure the report shows it to the user.
5. Add a row to **§7 "Controls to test in CI"**: scenario, threat ID, expected result. If the vulnerable lab (`lab/`) exists, add or plan the scenario there (the `test-engineer` agent can build it).
6. Bump the version line at the top (`Version 0.x — <date>`).
7. If the change also needs a technical decision, run `/new-decision`.

## Report
The IDs added or changed, one line each, and the CI scenario added.
