---
paths:
  - "internal/collectors/**"
  - "internal/definitions/**"
  - "internal/intercept/**"
---

# Parsers: all input is hostile (rule 6, D9, L4)

Configs, MCP tool descriptions, hook payloads and transcripts may be written by an attacker. Every reader must:

1. **Bound the size** before parsing: `io.LimitReader` with a per-format maximum, and an error (not a truncated parse) when the limit is hit.
2. **Bound the depth** of nested structures (JSON/TOML/YAML) and the number of elements.
3. **Not follow symlinks outside the scope**: resolve with `os.Lstat` / `filepath.EvalSymlinks`, then check the result is inside the allowed root. Detect symlink loops.
4. **Never execute** anything read (no `os/exec`; depguard bans it in collectors and definitions).
5. **Never send** what it read to an LLM or over the network.
6. **Skip Leurre's own FUSE mounts** (rule 7).
7. **Mask secrets at read time** (see `secrets-and-traps.md`).
8. Fail soft: a hostile or broken file → the file is skipped with a structured warning (path + reason, no content). Never a fatal error for the whole scan.

Libraries (D9): stdlib `encoding/json`; `github.com/tailscale/hujson` for JSON with comments; `github.com/pelletier/go-toml/v2`; `go.yaml.in/yaml/v4`. Use YAML decoding into typed structs with known fields; reject anchors/aliases bombs by size and depth limits.

**Required tests for every parser**
- A table test over real sample configs in `testdata/<agent>/<version>/`.
- A `Fuzz*` target seeded from those files; it must never panic, hang, or allocate without bound. `scripts/fuzz.sh` runs it; CI runs it for 20 s.
- Cases: giant file, deep nesting, symlink loop, symlink escaping the root, invalid UTF-8, empty file.

Use the `/new-parser` skill to scaffold all of this.
