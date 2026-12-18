---
paths:
  - "**/*.go"
---

# Go conventions (all Go code)

- Go ≥ 1.25 (`go.mod`), builds with `CGO_ENABLED=0`. Only `go test -race` turns cgo on.
- All code lives under `internal/` (plus `cmd/leurre/`). No public package.
- `context.Context` is the **first parameter** of any function that does I/O (files, sockets, `/proc`, FUSE, DB). Never store a context in a struct.
- Errors: wrap with `fmt.Errorf("doing x: %w", err)`, compare with `errors.Is` / `errors.As` (errorlint enforces this). Lowercase messages, no trailing punctuation.
- **Error messages and logs never contain secret or trap values**, nor raw content read from configs or transcripts. Name the file, the field and the trap ID instead (rules 1–2).
- No `panic` outside initialization (`init`, flag/template setup in `main`).
- No `fmt.Print*`/`println`: write to an `io.Writer` passed in (forbidigo enforces this).
- No HTTP server of any kind (`http.ListenAndServe`, `http.Server`, `httptest.NewServer` outside tests): forbidigo enforces this, D3.
- Imports: standard library + the allowed modules only (depguard + `scripts/check-deps.sh`). Need something new? Stop and use `/new-decision`.
- Tests:
  - table-driven, `t.Parallel()` where safe, `t.Context()` and `t.TempDir()`;
  - no network, no real home directory: build fake homes under `t.TempDir()`;
  - fixtures in `testdata/`; fake secrets carry `leurre:fake-secret` on the line;
  - every parser has a `Fuzz*` target (see `parsers.md`).
- Concurrency: every goroutine has an owner and a stop path (context). Run `go test -race`.
- Prefer small, explicit interfaces defined by the consumer, for testability (`/proc` readers, clock, keyring).
- `gofmt` runs automatically after every edit (PostToolUse hook).
