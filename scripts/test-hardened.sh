#!/usr/bin/env bash
# Installs hardened mode (D36) in a throwaway container with systemd and two
# users, attacks it as the protected user, and removes it. Nothing is written
# on this machine. Needs Docker; the container has no network.
#
# Usage: scripts/test-hardened.sh
#   LEURRE_TEST_MOUNTS, LEURRE_TEST_SCENARIO: other files to mount and to run
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/go/bin:$PATH"
tmp="$(mktemp -d)"
name="leurre-hardened-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT

read -ra mounts <<<"${LEURRE_TEST_MOUNTS:-}"
CGO_ENABLED=0 go build -o "$tmp/leurre" ./cmd/leurre
cp scripts/hardened/scenario.sh "$tmp/"
docker build -q -t leurre-hardened-test scripts/hardened >/dev/null
# SYS_ADMIN and /dev/fuse: systemd's sandbox and the trap mount.
# NET_ADMIN: systemd gives the daemon a network of its own, or none at all.
# SYS_PTRACE: root in the container looks at the daemon's namespaces.
# DAC_READ_SEARCH: the daemon's only privilege.
docker run -d --name "$name" --network none --cgroupns private \
  --cap-add SYS_ADMIN --cap-add DAC_READ_SEARCH --cap-add SYS_PTRACE --cap-add NET_ADMIN --device /dev/fuse \
  --security-opt apparmor=unconfined --security-opt seccomp=unconfined --security-opt writable-cgroups=true \
  --tmpfs /run --tmpfs /tmp:exec -v "$tmp:/t:ro" "${mounts[@]}" leurre-hardened-test >/dev/null
for _ in $(seq 50); do
  docker exec "$name" systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break
  sleep 0.2
done
docker exec "$name" bash "${LEURRE_TEST_SCENARIO:-/t/scenario.sh}"
