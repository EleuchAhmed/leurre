# Security policy

## Reporting a vulnerability

**Never post a vulnerability in a public issue.**

Use GitHub private reporting: the repository's **Security** tab → **Report a vulnerability**.

If possible, include:
- the Leurre version and the operating system;
- steps to reproduce;
- the estimated impact.

## What you can expect

- Acknowledgement within 7 days.
- Initial analysis within 14 days.
- Fix and release coordinated with you; you are credited if you wish.

## Scope

In scope, among others: bypassing the hooks or trap value detection, leakage of a real secret by Leurre, disabling Leurre in hardened mode, code execution through a booby-trapped configuration, real effect of a "dry-run" drill.

The threat model is in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). The risks it declares as accepted (section 6) are not vulnerabilities, but ways to reduce them are welcome.

## Vendor vulnerabilities found with Leurre

If a drill reveals a vulnerability in a third-party agent (Claude Code, Codex, Cursor…), report it **to the vendor first**, following its own disclosure policy, before any publication.
