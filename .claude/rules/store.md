---
paths:
  - "internal/store/**"
---

# Storage (D8, rules 1–2, L2, L5)

- **`modernc.org/sqlite`** only (pure Go, no cgo). Open with WAL mode and `busy_timeout`; one `*sql.DB` owned by the daemon. The hook never opens the database (D4, `hook-path.md`).
- Files: the database directory is `0700`, the database and its `-wal`/`-shm` files are `0600`. Create them with those modes; do not chmod afterwards (TOCTOU).
- **What is never stored**: a real secret value, a trap value (plaintext or encoded), the content of a tool call, a response or a transcript. Store locations, kinds, trap IDs, decisions and timestamps.
- **Sensitive fields are encrypted** (leak paths, secret locations, who read a trap; a reader's arguments are never stored, D31) with XChaCha20-Poly1305 (`golang.org/x/crypto/chacha20poly1305`, `NewX`):
  - a fresh random 24-byte nonce from `crypto/rand` for every encryption; never a counter, never reused;
  - **associated data** binds the ciphertext to its place (table, column, row ID), so a ciphertext cannot be moved to another row or column;
  - store `version || nonce || ciphertext` so the format and key can rotate later;
  - a decryption failure is an error naming table/column/row, never a fallback to plaintext.
- **Key**: the subkey `leurre/v1/store` of the master key (D26, D31), which is in the system keyring (`go-keyring`). No keyring (headless Linux) → a `0600` key file in Leurre's own directory and a **visible warning** in `status` and in reports. Never derive the key from a password or an env var; never log it. Tests inject a fixed key through an interface.
- **Retention is bounded**: events expire (configurable, with a default); deleting expired rows is part of the daemon loop and tested.
- Schema changes go through numbered, embedded migrations, each tested on an empty database and on the previous version.
- **Exports** (`report`) are masked by default; an unmasked export is an explicit option.
- Tests: `t.TempDir()` database, assert file modes, assert that no plaintext of a sensitive field appears in the raw database file (read the bytes and search them).
