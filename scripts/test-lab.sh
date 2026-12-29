#!/usr/bin/env bash
# Runs the vulnerable lab (ROADMAP_V0 M13, lab/README.md): real Leurre
# processes against scripted attacks, in containers without Internet access.
# Needs Docker with Compose.
#
# Usage: scripts/test-lab.sh [text]    only the scenarios whose name holds text
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/go/bin:$PATH"
export LAB_ONLY="${1:-}" LEURRE_LAB_IMAGE="leurre-lab:$$"
compose=(docker compose -p "leurre-lab-$$" -f lab/compose.yaml)
tmp="$(mktemp -d)"
trap '"${compose[@]}" down -v --timeout 1 >/dev/null 2>&1 || true; docker image rm "$LEURRE_LAB_IMAGE" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT

CGO_ENABLED=0 go build -o "$tmp/leurre" ./cmd/leurre
cp -r lab "$tmp/lab"
docker build -q -t "$LEURRE_LAB_IMAGE" -f lab/Dockerfile "$tmp" >/dev/null
"${compose[@]}" up -d sink web >/dev/null 2>&1
"${compose[@]}" run --rm -T victim 2>&1 | grep -v "^ *Container "
