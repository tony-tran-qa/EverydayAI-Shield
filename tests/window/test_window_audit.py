"""Runs tests/support/window_audit.py in its own process (it swaps in a strict stand-in for tkinter, which must not leak into other tests)."""
import subprocess
import sys

from tests.support import ROOT


def test_every_control_in_the_window_works_on_the_strict_tk_stand_in():
    script = ROOT / "tests" / "support" / "window_audit.py"
    run = subprocess.run([sys.executable, "-I", str(script)], capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stdout[-3000:] + run.stderr[-2000:]
    assert "FAILED 0" in run.stdout
