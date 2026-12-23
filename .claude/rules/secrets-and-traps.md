---
paths:
  - "internal/match/**"
  - "internal/traps/**"
  - "internal/intercept/**"
  - "internal/store/**"
  - "internal/report/**"
  - "internal/collectors/**"
---

# Secrets and trap values (rules 1, 2, 5; D5, D8)

**Real secrets**
- Mask a secret **as soon as it is read** from a config (keep only its location and kind, e.g. `env.OPENAI_API_KEY in ~/.codex/config.toml`). Never keep the value in a struct that outlives the parse.
- Never put a real value in a log, an error, the DB, a report, a test, a golden file or a panic message.

**Trap values (D5)**
- Never written in plaintext anywhere except inside the trap itself (the FUSE-served file or the opt-in fake profile).
- The daemon keeps only **HMAC-SHA256 fingerprints of every 12-character window**. The HMAC key is an HKDF subkey of the master key (keyring via `go-keyring`, or a `0600` key file with a warning; D26), never a file in the repo or an env var in tests. Tests inject a fixed key.
- **Trap values are derived** from the trap-value subkey and the trap ID (D26) and never stored: the registry holds ID, kind and placement only.
- Before matching, the input is **normalized**: decode base64-, hex- and URL-encoded-looking runs, plus the reversed string. Then every 12-character window is hashed and looked up.
- A match returns the **trap ID** only. Reports reference trap IDs, never values.
- Use constant-time comparison where fingerprints are compared one to one (`hmac.Equal`).

**Interception content (Block 3)**
- Never log the content of a tool call, a response or a transcript. Keep only the match result (trap ID, field, agent, decision).
- Transcripts are read as a stream and nothing is stored.
- Never proxy a server that carries tokens (OAuth, remote MCP).

**Storage (D8)**
- Sensitive fields (leak paths, secret locations) are encrypted with XChaCha20-Poly1305 (`golang.org/x/crypto/chacha20poly1305`), key in the keyring; `0600` key file fallback with a warning.
- Exports are masked by default.

**Tests**
- Fake trap values must have a realistic, valid format (checksums) and carry `leurre:fake-secret` on their line, or `scripts/check-secrets.sh` fails.
