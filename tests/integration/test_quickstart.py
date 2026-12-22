"""The README's quick start table is backed by this script, so run it for real."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.opa


@pytest.mark.usefixtures("opa_binary")
def test_quickstart_verdicts() -> None:
    completed = subprocess.run(
        [sys.executable, "examples/quickstart.py"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    verdicts = [
        line.split()[0] for line in completed.stdout.splitlines() if line.startswith(("ALLOW", "D"))
    ]
    assert verdicts == ["ALLOW", "DENY", "DENY", "ALLOW", "DENY", "DENY", "DENY", "DENY"]


@pytest.mark.usefixtures("opa_binary")
@pytest.mark.parametrize("script", ["guarded_tools.py", "run_scenarios.py"])
def test_other_examples(script: str) -> None:
    completed = subprocess.run(
        [sys.executable, f"examples/{script}"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
