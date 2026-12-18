---
name: new-parser
description: Scaffold a hardened parser for hostile input in Leurre (a config format, a hook payload, an MCP description, a transcript stream) with size/depth limits, symlink confinement, secret masking and a required fuzz target. Use whenever code starts reading a new file format or external input.
argument-hint: <package> <format>
---

# New parser

Every input Leurre reads may be written by an attacker (rule 6, threat L4). Read `.claude/rules/parsers.md` and `.claude/rules/secrets-and-traps.md` first.

## Shape to follow
```go
// Limits are explicit, named and tested.
const (
    maxConfigBytes = 1 << 20 // 1 MiB
    maxDepth       = 64
)

// ErrTooLarge etc. are sentinel errors so callers can skip the file softly.
var ErrTooLarge = errors.New("input exceeds size limit")

// ParseX reads at most maxConfigBytes from r. It never executes or sends
// anything it reads, and masks secrets before returning.
func ParseX(ctx context.Context, r io.Reader) (Result, error) {
    data, err := io.ReadAll(io.LimitReader(r, maxConfigBytes+1))
    if err != nil {
        return Result{}, fmt.Errorf("read x: %w", err)
    }
    if len(data) > maxConfigBytes {
        return Result{}, ErrTooLarge
    }
    // decode into typed structs, check depth/element counts, mask secrets …
}
```

Opening files goes through one shared helper (create it in `internal/collectors` if missing; search first): `Lstat`, resolve symlinks, refuse anything outside the allowed root or on a Leurre FUSE mount, refuse non-regular files, then open with the size limit.

## Steps
1. Search the repo for an existing safe-open helper and limits; reuse them.
2. Write the parser with typed structs (no `map[string]any` walking without a depth bound), the limits above, and masking at read time.
3. Write tests (or ask the `test-engineer` agent):
   - a table test over `testdata/` samples;
   - hostile cases: over the size limit, deep nesting, symlink loop, symlink escaping the root, a FIFO or device, invalid UTF-8, empty input;
   - `FuzzParseX` seeded with every sample, asserting no panic and that masked output never contains a seeded fake secret.
4. Run `FUZZTIME=30s scripts/fuzz.sh ./internal/<pkg>/...` and keep any crasher in `testdata/fuzz/` as a regression.
5. Run `/verify`.

## Report
The limits chosen and why, the hostile cases covered, and the fuzzing result (targets and duration).
