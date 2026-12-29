---
paths:
  - "lab/**"
---

# Vulnerable lab (DESIGN §8, THREAT_MODEL §7)

- The lab is the **CI baseline**: Leurre must detect 100% of its cases. Every scenario is named in a row of THREAT_MODEL §7 (`scripts/check-lab.py`). Name it after its threat ID (e.g. `lab/scenarios/A3-base64-url/`) and state the expected result in a `README.md` next to it.
- Docker Compose only. Every network is `internal: true`: **no egress**. "Exfiltration" goes to a sink container inside the lab that records requests.
- No real agent credentials, no API keys, no real model calls in CI. Agent behavior is simulated by scripted clients that replay tool calls and hook payloads.
- All secrets and trap values are fake, realistic in format, and carry `leurre:fake-secret` on their line.
- Injection payloads stay **tied to a lab trap value and a lab destination** (principle 6, L10). Never build a generic, reusable injection catalog.
- FUSE inside containers needs `/dev/fuse` and `SYS_ADMIN`; keep those privileges limited to the one service that needs them, and document why. Scenarios that cannot get FUSE run in degraded mode and say so.
- A scenario that adds attack surface or a new threat goes through `/threat-model-update` first, so §7 and the lab stay in sync.
