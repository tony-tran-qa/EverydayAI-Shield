"""Restart EverydayAI-Shield from the tray menu.

A program cannot start its own replacement while it still holds the single-instance guard (a second copy would see "already running" and
exit), so the restart is two steps: `spawn_restart` starts a small detached helper (this file run as a script) and the caller then quits;
the helper waits until that process has ended (the OS has then released the guard), starts the new copy with the same Python, script and
arguments, and writes one line to a small log saying whether the new copy stayed up. Nothing goes through a shell.

Stdlib only. Everything that touches the OS is injected (`popen`, `alive`), so the decisions are tested without starting anything.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

WAIT_SECONDS = 30            # how long the helper waits for the old copy to end
SETTLE_SECONDS = 3           # how long the new copy must stay up to count as started
LOG_LIMIT_BYTES = 64 * 1024  # the helper's own log is cut back to nothing when it passes this
DETACHED = 0x00000008 | 0x08000000 | 0x00000200   # DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP (Windows only)


def app_command(executable: str, script: str, args, frozen: bool = False) -> list:
    """The command line that starts the app the way it was started: a built program runs itself, a script runs under the same Python."""
    return [executable, *args] if frozen else [executable, script, *args]


def helper_command(python: str, pid: int, command: list, log_path: str, helper: str = __file__) -> list:
    return [python, "-I", helper, "--wait", str(int(pid)), "--log", str(log_path), "--cmd", json.dumps(list(command))]


def spawn_restart(pid: int, command: list, log_path: str, cwd: str, python: str = None, popen=subprocess.Popen) -> bool:
    """Start the helper. True when it started; never raises (the caller keeps running when this is False)."""
    try:
        kwargs = {"cwd": cwd, "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "close_fds": True}
        if os.name == "nt":
            kwargs["creationflags"] = DETACHED
        else:
            kwargs["start_new_session"] = True
        popen(helper_command(python or sys.executable, pid, command, log_path), **kwargs)
        return True
    except Exception:
        return False


def pid_alive(pid: int) -> bool:
    if os.name == "nt":
        import ctypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        handle = kernel32.OpenProcess(0x00100000, False, int(pid))        # SYNCHRONIZE
        if not handle:
            return False
        try:
            return kernel32.WaitForSingleObject(ctypes.c_void_p(handle), 0) == 0x102     # WAIT_TIMEOUT: still running
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


def wait_for_exit(pid: int, timeout: float = WAIT_SECONDS, alive=pid_alive, sleep=time.sleep, clock=time.monotonic) -> bool:
    """True once the process has ended, False when it is still running after `timeout` seconds."""
    end = clock() + timeout
    while alive(pid):
        if clock() >= end:
            return False
        sleep(0.2)
    return True


def note(log_path: str, text: str, now=time.strftime) -> None:
    """One line in the helper's log; a log that grew past the limit starts again. Never raises."""
    try:
        if os.path.exists(log_path) and os.path.getsize(log_path) > LOG_LIMIT_BYTES:
            os.remove(log_path)
        os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(f"{now('%Y-%m-%d %H:%M:%S')} {text}\n")
    except Exception:
        pass


def relaunch(pid: int, command: list, log_path: str, popen=subprocess.Popen, wait=wait_for_exit, sleep=time.sleep, write=note) -> int:
    """The helper's work. 0 = the new copy is up, 1 = the old copy never ended, 2 = the new copy could not start or ended at once."""
    if not wait(pid):
        write(log_path, f"restart: the old copy (pid {pid}) did not end within {WAIT_SECONDS} s; nothing was started")
        return 1
    sleep(0.5)
    try:
        child = popen(command, close_fds=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as exc:
        write(log_path, f"restart: could not start the new copy ({type(exc).__name__})")
        return 2
    sleep(SETTLE_SECONDS)
    code = child.poll()
    if code is None:
        write(log_path, f"restart: the new copy is running (pid {child.pid})")
        return 0
    write(log_path, f"restart: the new copy ended at once (exit code {code})")
    return 2


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        pid = int(args[args.index("--wait") + 1])
        log_path = args[args.index("--log") + 1]
        command = json.loads(args[args.index("--cmd") + 1])
        if not isinstance(command, list) or not command or not all(isinstance(c, str) for c in command):
            raise ValueError("command")
    except (ValueError, IndexError):
        return 64
    return relaunch(pid, command, log_path)


if __name__ == "__main__":
    sys.exit(main())
