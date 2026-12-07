"""TRACE-01: the security docs must agree with each other.

Runs the checker from tools/ on docs/. If someone adds a threat without tests
(or a test without a threat) this fails before the change can be merged.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_trace_01_docs_are_consistent():
    result = subprocess.run(
        [sys.executable, "tools/check_traceability.py", "docs"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
