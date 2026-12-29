#!/usr/bin/env python3
"""Every row of THREAT_MODEL \u00a77 must name what checks it (a lab scenario, a Go
test, scripts/test-hardened.sh) and it must exist. Every lab scenario must be
in the table. Rows about drills wait for v1."""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
section = (ROOT / "docs/THREAT_MODEL.md").read_text(encoding="utf-8").split("\n## 7. ")[1]
rows = [r for r in re.findall(r"^\| .* \|$", section, re.M) if not r.startswith("| Scenario |")]
tests = set()
for d in ("cmd", "internal"):
    for f in (ROOT / d).rglob("*_test.go"):
        tests |= set(re.findall(r"^func ((?:Test|Fuzz)\w+)\(", f.read_text(encoding="utf-8"), re.M))
scenarios = {p.parent.name for p in ROOT.glob("lab/scenarios/*/scenario.py")}

errors, named = [], set()
for row in rows:
    lab = set(re.findall(r"`lab/scenarios/([^`]+)`", row))
    go = set(re.findall(r"`((?:Test|Fuzz)\w+)`", row))
    named |= lab
    errors += [f"no such scenario: {n}" for n in sorted(lab - scenarios)] + [f"no such test: {n}" for n in sorted(go - tests)]
    if not (lab or go or "scripts/test-hardened.sh" in row or row.startswith("| Drill: ")):
        errors.append(f"nothing checks this row: {row[:100]}")
errors += [f"not in the table: lab/scenarios/{n}" for n in sorted(scenarios - named)]
errors += [f"no README.md: lab/scenarios/{n}" for n in sorted(scenarios) if not (ROOT / "lab/scenarios" / n / "README.md").exists()]
if not rows or not scenarios:
    errors.append("the table or the lab was not found")
for e in errors:
    print("check-lab:", e, file=sys.stderr)
if errors:
    sys.exit(1)
print(f"check-lab: OK ({len(rows)} rows, {len(scenarios)} scenarios)")
