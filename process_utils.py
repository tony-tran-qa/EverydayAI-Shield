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
import threading
import time

CREATE_NO_WINDOW = 0x08000000
SLOW_COMMAND_SECONDS = 3.0
_log = logging.getLogger("EverydayAI-Shield")
_IS_WINDOWS = os.name == "nt"
_looking = threading.local()          # what the check on this thread could not look at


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


def start_looking() -> list:
    """Called before a check runs, on the check's own thread. The list fills up with what that check could not look at."""
    _looking.missed = []
    return _looking.missed


def could_not_look(what: str) -> None:
    """A check calls this when it could not see a part of what it is there for. The engine then never shows its result as PASS (engine.not_seen).
    `what` is a short sentence without personal data. run_hidden calls it by itself for a command that gave no answer."""
    missed = getattr(_looking, "missed", None)
    if missed is not None and what not in missed:
        missed.append(what)


def run_hidden(*args, **kwargs):
    """subprocess.run without a console window. Slow or failed launches are logged with their duration."""
    started = time.monotonic()
    failure = ""
    try:
        return subprocess.run(*args, **_with_no_window(kwargs))
    except Exception as exc:
        failure = type(exc).__name__
        if isinstance(exc, subprocess.TimeoutExpired):
            could_not_look(f"{_program_name(args, kwargs)} gave no answer within {exc.timeout:g} seconds")
        elif not isinstance(exc, FileNotFoundError):            # a program that is not installed is a normal answer
            could_not_look(f"{_program_name(args, kwargs)} could not be started ({failure})")
        raise
    finally:
        elapsed = time.monotonic() - started
        if failure or elapsed >= SLOW_COMMAND_SECONDS:
            _log.warning("Command %s: %s after %.1f s", _program_name(args, kwargs), failure or "slow", elapsed)


def popen_hidden(*args, **kwargs):
    """subprocess.Popen without a console window."""
    return subprocess.Popen(*args, **_with_no_window(kwargs))