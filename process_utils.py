"""
Process launching for EverydayAI-Shield.

Every child process the Shield starts must go through run_hidden() / popen_hidden() so that no
console window is created. Without CREATE_NO_WINDOW, a GUI-subsystem parent (pythonw.exe, a
service, a scheduled task) makes Windows open a visible console for each netstat, tasklist or
PowerShell call. A test (tests/repository/test_no_raw_subprocess.py) fails if any module calls subprocess
directly, so a new check cannot reintroduce the problem.
"""

import logging
import os
import subprocess
import threading
import time

import full_speed

CREATE_NO_WINDOW = 0x08000000
SLOW_COMMAND_SECONDS = 3.0
LONG_WORK_SECONDS = 600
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


def _start(*args, **kwargs):
    child = subprocess.Popen(*args, **kwargs)
    full_speed.ask(getattr(child, "_handle", None) or 0)
    return child


def run_program(*args, input=None, capture_output=False, timeout=None, check=False, **kwargs):          # noqa: A002  the names of subprocess.run
    """subprocess.run, for a program that is asked to run at full speed: subprocess.run itself does not give access to the program it started."""
    if input is not None:
        kwargs["stdin"] = subprocess.PIPE
    if (kwargs.get("text") or kwargs.get("encoding")) and "errors" not in kwargs:       # Windows' own tools answer in another character set than Python expects: one ü must not cost the whole answer
        kwargs["errors"] = "replace"
    if capture_output:
        kwargs["stdout"] = kwargs["stderr"] = subprocess.PIPE
    with _start(*args, **kwargs) as child:
        try:
            out, err = child.communicate(input, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            child.kill()
            exc.stdout, exc.stderr = child.communicate()
            raise
        except BaseException:
            child.kill()
            raise
        code = child.poll()
    if check and code:
        raise subprocess.CalledProcessError(code, child.args, output=out, stderr=err)
    return subprocess.CompletedProcess(child.args, code, out, err)


def run_hidden(*args, **kwargs):
    """subprocess.run without a console window. Slow or failed launches are logged with their duration."""
    started = time.monotonic()
    failure = ""
    try:
        return run_program(*args, **_with_no_window(kwargs))
    except Exception as exc:
        failure = type(exc).__name__
        if isinstance(exc, subprocess.TimeoutExpired):
            could_not_look(f"{_program_name(args, kwargs)} gave no answer within {exc.timeout:g} seconds")
        elif not isinstance(exc, FileNotFoundError):            # a program that is not installed is a normal answer
            could_not_look(f"{_program_name(args, kwargs)} could not be started ({failure})")
        raise
    finally:
        elapsed = time.monotonic() - started
        if failure or elapsed >= SLOW_COMMAND_SECONDS and not (kwargs.get("timeout") or 0) >= LONG_WORK_SECONDS:      # work that may take minutes is not "slow"
            _log.warning("Command %s: %s after %.1f s", _program_name(args, kwargs), failure or "slow", elapsed)


def own_processes() -> set:
    """The numbers of this program and of what it started itself, as text. What those started is not in it."""
    out = {str(os.getpid())}
    if os.name != "nt":
        return out
    import ctypes
    from ctypes import wintypes

    class Entry(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD), ("pid", wintypes.DWORD), ("heap", ctypes.c_size_t), ("module", wintypes.DWORD), ("threads", wintypes.DWORD),
                    ("parent", wintypes.DWORD), ("priority", wintypes.LONG), ("flags", wintypes.DWORD), ("name", wintypes.WCHAR * 260)]
    k = ctypes.WinDLL("kernel32")
    k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k.Process32FirstW.argtypes = k.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    seen = k.CreateToolhelp32Snapshot(2, 0)
    if seen in (None, wintypes.HANDLE(-1).value):
        return out
    try:
        entry = Entry()
        entry.size = ctypes.sizeof(entry)
        more = k.Process32FirstW(seen, ctypes.byref(entry))
        while more:
            if entry.parent == os.getpid():
                out.add(str(entry.pid))
            more = k.Process32NextW(seen, ctypes.byref(entry))
    finally:
        k.CloseHandle(seen)
    return out


def popen_hidden(*args, **kwargs):
    """subprocess.Popen without a console window."""
    return _start(*args, **_with_no_window(kwargs))