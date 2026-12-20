#!/usr/bin/env python3
"""Checks that every test docs/THREAT_MODEL.md cites still exists.

The threat model points to tests as evidence (`Suite.Name` in backticks).
If one is renamed or deleted, the document would quietly cite nothing, so
CI runs this after building: it lists the tests in both test binaries and
fails on any citation that isn't among them.

    python3 scripts/check_threat_model.py [BUILD_DIR]
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "docs" / "THREAT_MODEL.md"
CITATION = re.compile(r"`([A-Z][A-Za-z0-9]*\.[A-Z][A-Za-z0-9_]*)`")


def list_tests(binary: Path) -> set[str]:
    out = subprocess.run([str(binary), "--gtest_list_tests"], check=True, capture_output=True, text=True).stdout
    tests, suite = set(), ""
    for line in out.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            suite = line.split()[0]  # "Suite."
        else:
            tests.add(suite + line.split()[0])
    return tests


def main() -> int:
    build = ROOT / (sys.argv[1] if len(sys.argv) > 1 else "build")
    known = set()
    for name in ("etg_tests", "etg_no_alloc_tests"):
        binary = build / name
        if not binary.exists():
            print(f"missing {binary}: build the tests first", file=sys.stderr)
            return 2
        known |= list_tests(binary)

    cited = CITATION.findall(DOC.read_text())
    missing = sorted({c for c in cited if c not in known})
    if missing:
        print(f"{DOC.relative_to(ROOT)} cites tests that don't exist:", file=sys.stderr)
        for m in missing:
            print(f"  {m}", file=sys.stderr)
        return 1
    print(f"{DOC.relative_to(ROOT)}: all {len(set(cited))} cited tests exist")
    return 0


if __name__ == "__main__":
    sys.exit(main())
