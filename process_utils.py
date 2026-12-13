"""
Process launching for EverydayAI-Shield.

Every child process the Shield starts must go through run_hidden() / popen_hidden() so that no
console window is created. Without CREATE_NO_WINDOW, a GUI-subsystem parent (pythonw.exe, a
service, a scheduled task) makes Windows open a visible console for each netstat, tasklist or
PowerShell call. A test (tests/test_no_raw_subprocess.py) fails if any module calls subprocess
directly, so a new check cannot reintroduce the problem.
"""

import os
import subprocess

CREATE_NO_WINDOW = 0x08000000
_IS_WINDOWS = os.name == "nt"


def _with_no_window(kwargs: dict) -> dict:
    """Return kwargs with CREATE_NO_WINDOW added (Windows only), keeping any flags already set."""
    if _IS_WINDOWS:
        kwargs["creationflags"] = kwargs.get("creationflags", 0) | CREATE_NO_WINDOW
    return kwargs


def run_hidden(*args, **kwargs):
    """subprocess.run without a console window."""
    return subprocess.run(*args, **_with_no_window(kwargs))


def popen_hidden(*args, **kwargs):
    """subprocess.Popen without a console window."""
    return subprocess.Popen(*args, **_with_no_window(kwargs))