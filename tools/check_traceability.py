"""Checks that the security documents agree with each other (test TRACE-01).

  1. Every threat in SECURITY_THREAT_MODEL.md lists at least one test.
  2. Every test a threat lists exists in SECURITY_TEST_PLAN.md.
  3. Every test in the plan belongs to at least one threat (the TRACE tests are the exception).
  4. Every test prefix (AUTH, RLS, ...) has a place where it runs in the plan.
  5. Every document has a Status line on line 3.

Run it with:  python tools/check_traceability.py docs
"""
import re
import sys
from pathlib import Path

ID = re.compile(r"^[A-Z]+(?:-[A-Z0-9]+)+$")


def test_ids_in_plan(text):
    ids = set()
    for line in text.splitlines():
        if line.startswith("|"):
            first = line.split("|")[1].strip()
            if ID.match(first):
                ids.add(first)
    return ids


def run_prefixes(text):
    block = text.split("## Where each test group runs")[1].split("\n## ")[0]
    prefixes = set()
    for line in block.splitlines():
        if line.startswith("|") and "---" not in line:
            first = line.split("|")[1]
            prefixes.update(p.strip() for p in first.split(","))
    return prefixes


def threats(text):
    found = {}
    for part in re.split(r"\n## (?=T\d\d )", text)[1:]:
        tid = part[:3]
        m = re.search(r"\*\*Automated tests:\*\* (.+)", part)
        found[tid] = [t.strip() for t in m.group(1).split(",")] if m else []
    return found


def main(folder):
    d = Path(folder)
    plan = (d / "SECURITY_TEST_PLAN.md").read_text()
    model = (d / "SECURITY_THREAT_MODEL.md").read_text()
    plan_ids, prefixes, thr = test_ids_in_plan(plan), run_prefixes(plan), threats(model)
    errors = []

    for tid, tests in thr.items():
        if not tests:
            errors.append(f"{tid}: no tests listed")
        for t in tests:
            if t not in plan_ids:
                errors.append(f"{tid}: {t} is not in the test plan")
    used = {t for tests in thr.values() for t in tests}
    for t in sorted(plan_ids - used):
        if not t.startswith("TRACE"):
            errors.append(f"{t}: in the test plan but tied to no threat")
    for t in sorted(plan_ids):
        if t.split("-")[0] not in prefixes:
            errors.append(f"{t}: prefix has no 'where it runs' entry")
    summary_rows = len(re.findall(r"^\| T\d\d \|", model, re.M))
    if summary_rows != len(thr):
        errors.append(f"summary lists {summary_rows} threats but {len(thr)} sections exist")
    for f in sorted(d.glob("*.md")):
        head = f.read_text().splitlines()[2:3]
        if f.name not in ("PROJECT_STATUS.md", "PHASE0_REVIEW_CHECKLIST.md") and not (head and head[0].startswith("Status:")):
            errors.append(f"{f.name}: missing Status line")

    print(f"{len(thr)} threats, {len(plan_ids)} tests, {len(used)} tests tied to threats")
    for e in errors:
        print("FAIL", e)
    print("OK" if not errors else f"{len(errors)} problem(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "docs"))
