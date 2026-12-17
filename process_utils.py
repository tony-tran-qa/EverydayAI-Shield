"""
Process launching for EverydayAI-Shield.

Every child process the Shield starts must go through run_hidden() / popen_hidden() so that no
console window is created. Without CREATE_NO_WINDOW, a GUI-subsystem parent (pythonw.exe, a
service, a scheduled task) makes Windows open a visible console for each netstat, tasklist or
PowerShell call. A test (tests/test_no_raw_subprocess.py) fails if any module calls subprocess
directly, so a new check cannot reintroduce the problem.
"""

import logging
import os
import subprocess
import time

CREATE_NO_WINDOW = 0x08000000
SLOW_COMMAND_SECONDS = 3.0
_log = logging.getLogger("EverydayAI-Shield")
_IS_WINDOWS = os.name == "nt"


def _with_no_window(kwargs: dict) -> dict:
    """Return kwargs with CREATE_NO_WINDOW added (Windows only), keeping any flags already set."""
    if _IS_WINDOWS:
        kwargs["creationflags"] = kwargs.get("creationflags", 0) | CREATE_NO_WINDOW
    return kwargs


def _program_name(args, kwargs) -> str:
    """Program name only: arguments can hold paths or other personal data."""
    cmd = args[0] if args else kwargs.get("args", "")
    if isinstance(cmd, (list, tuple)):
        cmd = cmd[0] if cmd else ""
    else:
        cmd = (str(cmd).split() or [""])[0]
    return os.path.basename(str(cmd)) or "unknown"


def run_hidden(*args, **kwargs):
    """subprocess.run without a console window. Slow or failed launches are logged with their duration."""
    started = time.monotonic()
    failure = ""
    try:
        return subprocess.run(*args, **_with_no_window(kwargs))
    except Exception as exc:
        failure = type(exc).__name__
        raise
    finally:
        elapsed = time.monotonic() - started
        if failure or elapsed >= SLOW_COMMAND_SECONDS:
            _log.warning("Command %s: %s after %.1f s", _program_name(args, kwargs), failure or "slow", elapsed)


def popen_hidden(*args, **kwargs):
    """subprocess.Popen without a console window."""
    return subprocess.Popen(*args, **_with_no_window(kwargs))