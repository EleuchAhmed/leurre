#!/usr/bin/env bash
# Rule 9: no new dependency without an entry in docs/DECISIONS.md.
# Source of truth: the "List of allowed dependencies" table in docs/DECISIONS.md.
# Checks that:
#   1. every direct requirement and replacement in go.mod is in that table;
#   2. the list in CLAUDE.md matches the table;
#   3. the depguard allowlist in .golangci.yml matches the table.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - <<'PY'
import json, re, subprocess, sys

def section(text, heading_re):
    m = re.search(heading_re, text, re.M)
    if not m:
        return None
    rest = text[m.end():]
    nxt = re.search(r"^## ", rest, re.M)
    return rest[: nxt.start()] if nxt else rest

errors = []

decisions = open("docs/DECISIONS.md", encoding="utf-8").read()
sec = section(decisions, r"^## List of allowed dependencies.*$")
if sec is None:
    sys.exit("check-deps: 'List of allowed dependencies' section not found in docs/DECISIONS.md")
allowed = set()
for line in sec.splitlines():
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    if len(cells) >= 2:
        allowed.update(re.findall(r"`([^`]+)`", cells[1]))
if not allowed:
    sys.exit("check-deps: allowed-dependency table is empty or unparsable")

# 1. go.mod direct requirements
mod = json.loads(subprocess.run(["go", "mod", "edit", "-json"], check=True,
                                capture_output=True, text=True).stdout)
for req in mod.get("Require") or []:
    if req.get("Indirect"):
        continue
    if req["Path"] not in allowed:
        errors.append(f"go.mod requires {req['Path']}, which is not in the DECISIONS.md allowed table "
                      f"(add a D-entry first: /new-decision)")

# A replace directive can swap an allowed module for another one.
for rep in mod.get("Replace") or []:
    new = rep["New"]["Path"]
    if new not in allowed:
        errors.append(f"go.mod replaces {rep['Old']['Path']} with {new}, which is not in the DECISIONS.md "
                      f"allowed table (local paths must not be committed either)")

# 2. CLAUDE.md list
claude = open("CLAUDE.md", encoding="utf-8").read()
csec = section(claude, r"^## Allowed dependencies.*$")
if csec is None:
    errors.append("CLAUDE.md: 'Allowed dependencies' section not found")
else:
    listed = set(re.findall(r"`([^`]+)`", csec))
    if listed != allowed:
        errors.append(f"CLAUDE.md allowed list differs from DECISIONS.md: "
                      f"missing={sorted(allowed - listed)} extra={sorted(listed - allowed)}")

# 3. depguard allowlist
lint = open(".golangci.yml", encoding="utf-8").read()
m = re.search(r"# BEGIN allowed-deps.*?\n(.*?)# END allowed-deps", lint, re.S)
if not m:
    errors.append(".golangci.yml: allowed-deps markers not found")
else:
    dg = set(re.findall(r"^\s*-\s*(\S+)\s*$", m.group(1), re.M))
    if dg != allowed:
        errors.append(f".golangci.yml depguard list differs from DECISIONS.md: "
                      f"missing={sorted(allowed - dg)} extra={sorted(dg - allowed)}")

if errors:
    for e in errors:
        print(f"check-deps: {e}", file=sys.stderr)
    sys.exit(1)
print(f"check-deps: OK ({len(allowed)} allowed modules, go.mod, CLAUDE.md and depguard consistent)")
PY
