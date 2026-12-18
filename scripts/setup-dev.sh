#!/usr/bin/env bash
# Sets up the Leurre development toolchain on Linux (WSL Ubuntu or native).
# Idempotent: safe to run again. No sudo needed: everything goes under $HOME.
# Go is downloaded from go.dev and its SHA-256 is checked against the
# official go.dev release listing before extraction. Never `curl | bash`.
set -euo pipefail

GO_VERSION="${GO_VERSION:-go1.27.5}"
GOPLS_VERSION="v0.25.0"
GOVULNCHECK_VERSION="v1.11.0"
GOLANGCI_LINT_VERSION="v2.16.0"

GO_ROOT="$HOME/.local/go"
GO_BIN_DIR="$HOME/go/bin"

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[[ "$(uname -s)" == "Linux" ]] || die "Leurre v0 is Linux-only; run this inside WSL or Linux"

case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac

for tool in curl python3 tar sha256sum git; do
  command -v "$tool" >/dev/null || die "missing required tool: $tool"
done

install_go() {
  if [[ -x "$GO_ROOT/bin/go" ]] && [[ "$("$GO_ROOT/bin/go" env GOVERSION)" == "$GO_VERSION" ]]; then
    log "Go $GO_VERSION already installed in $GO_ROOT"
    return
  fi
  local file="$GO_VERSION.linux-$ARCH.tar.gz"
  local expected
  expected="$(curl -fsSL 'https://go.dev/dl/?mode=json&include=all' | python3 -c '
import json, sys
want = sys.argv[1]
for rel in json.load(sys.stdin):
    for f in rel["files"]:
        if f["filename"] == want:
            print(f["sha256"]); sys.exit(0)
sys.exit(1)
' "$file")" || die "could not find checksum for $file on go.dev"

  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN
  log "Downloading $file"
  curl -fsSL -o "$tmp/$file" "https://go.dev/dl/$file"
  echo "$expected  $tmp/$file" | sha256sum -c --quiet - || die "checksum mismatch for $file"
  log "Checksum OK, installing to $GO_ROOT"
  rm -rf "$GO_ROOT"
  mkdir -p "$(dirname "$GO_ROOT")"
  tar -C "$tmp" -xzf "$tmp/$file"
  mv "$tmp/go" "$GO_ROOT"
}

ensure_path() {
  local line='export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"'
  for rc in "$HOME/.profile" "$HOME/.bashrc"; do
    [[ -f "$rc" ]] || touch "$rc"
    grep -qxF "$line" "$rc" || { printf '\n# Leurre dev toolchain\n%s\n' "$line" >> "$rc"; log "PATH added to $rc"; }
  done
  export PATH="$GO_ROOT/bin:$GO_BIN_DIR:$PATH"
}

install_tools() {
  log "Installing gopls $GOPLS_VERSION"
  go install "golang.org/x/tools/gopls@$GOPLS_VERSION"
  log "Installing govulncheck $GOVULNCHECK_VERSION"
  go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION"
  log "Installing golangci-lint $GOLANGCI_LINT_VERSION"
  go install "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$GOLANGCI_LINT_VERSION"
}

check_fuse() {
  if [[ -c /dev/fuse ]] && command -v fusermount3 >/dev/null; then
    log "FUSE available (/dev/fuse, fusermount3)"
  else
    log "WARNING: FUSE not available; trap-file tests will run in degraded mode (D6)"
  fi
}

install_go
ensure_path
install_tools
check_fuse

log "Done:"
go version
gopls version | head -1
govulncheck -version | head -3 | tail -1 || true
golangci-lint version
log "Open a new shell (or run: source ~/.profile) to get the tools on PATH."
