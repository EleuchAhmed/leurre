---
name: security-audit
description: Deep, on-demand security audit of Leurre (before a release, after a large milestone, or when the user asks), using the claude-security plugin with Leurre's own rules, decisions and threat model as context, then recording confirmed findings in docs/THREAT_MODEL.md. Heavier than /review-change; never applies patches on its own.
argument-hint: "[scope: path | branch | whole repo]"
disable-model-invocation: true
---

# Security audit

`/review-change` checks one change. This skill audits a whole scope with the `claude-security` plugin's multi-agent scan, framed by Leurre's own security model.

## 1. Check
- The `claude-security` plugin is installed (`claude plugin list`). If not, tell the user how to install it (`claude plugin install claude-security@claude-plugins-official --scope project`) and stop.
- Remind the user, once, that the scan sends code to an Anthropic model (D22: dev tooling only, rule 5 unaffected), and that a whole-repository scan is long and costly. Confirm the scope.

## 2. Context to give the scan
Leurre's security model is already written down: use it, do not let the plugin invent another one.
- The 10 non-negotiable rules in `CLAUDE.md`.
- `docs/THREAT_MODEL.md`: actors M1–M6, threats A1–A9 and L1–L13, accepted risks R1–R4 (accepted risks are **not** findings). The most important attacker is **M3: a manipulated agent running as the same user**, plus **hostile config files and hook payloads** (L4).
- `docs/DECISIONS.md` D3 (socket), D4 (fail behavior), D5 (HMAC windows), D6 (FUSE), D7 (hardened mode), D8 (storage).
- Do **not** use the plugin's `threat-model` skill to write a threat model: `docs/THREAT_MODEL.md` is the only one and changes through `/threat-model-update`.

## 3. Run
Use the `claude-security:claude-security` skill to scan the chosen scope with that context. For a pre-release audit of the attack surface, `claude-security:attack-surface-analysis` is an option; ask first, it is long.

## 4. Triage
For each finding the scan confirms:
- read the code yourself and check the finding against the rules and threats above; drop false positives with a one-line reason;
- map it to a threat ID (existing A/L row, or a new one);
- severity and the smallest fix.

Patches the plugin generates are **proposals**. Never apply one without the user's explicit go-ahead, and then through the normal flow (`/implement` or a fix commit, `/review-change`, `/verify`).

## 5. Record
- New or changed threats, countermeasures and §7 CI scenarios → `/threat-model-update`.
- Never put exploit details for an unfixed issue in a public file or issue: SECURITY.md applies to our own findings too. Tell the user what is unfixed.

## Report
Scope scanned, findings (confirmed / dropped with reasons), threat model changes, and the fixes proposed (not applied).
