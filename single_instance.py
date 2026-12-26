"""
Single-instance guard for EverydayAI-Shield.

Two copies of the Shield would each run every check, write the same log and start duplicate
background scans. acquire() takes a named OS object that the system releases automatically when
the process ends or crashes, so it can never be left stale.

Windows: a named mutex in the Local (per-logon-session) namespace. If the first copy runs
elevated, a normal copy gets ERROR_ACCESS_DENIED opening it, which also means "already running".
Other systems: an exclusive advisory lock on a file in the temp folder.
The Windows service runs in session 0 and is not covered by the per-session name.
"""

import os
import sys
import tempfile

DEFAULT_NAME = "EverydayAI-Shield"
_ERROR_ACCESS_DENIED = 5
_ERROR_ALREADY_EXISTS = 183
_held = []  # keeps handles / files alive for the life of the process


def acquire(name: str = DEFAULT_NAME) -> bool:
    """Return True if this is the only running instance (and hold it), False if another exists."""
    if os.name == "nt":
        return _acquire_windows(name)
    return _acquire_posix(name)


def running(name: str = DEFAULT_NAME) -> bool:
    """Is a copy running now? It only looks: nothing is held, so it can never keep one from starting. When it cannot be told, True."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenMutexW.restype, kernel32.OpenMutexW.argtypes = wintypes.HANDLE, [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        ctypes.set_last_error(0)
        handle = kernel32.OpenMutexW(0x00100000, False, "Local\\" + name)                 # SYNCHRONIZE: the least there is
        if handle:
            kernel32.CloseHandle(handle)
        return bool(handle) or ctypes.get_last_error() != 2                               # 2: there is none
    import fcntl
    try:
        with open(_lock_file(name), encoding="utf-8") as fh:
            fcntl.flock(fh, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return False
    except FileNotFoundError:
        return False
    except OSError:
        return True


def release() -> None:
    """Release everything acquire() holds (used by tests; the OS does this at process exit)."""
    while _held:
        item = _held.pop()
        if os.name == "nt":
            import ctypes
            ctypes.WinDLL("kernel32").CloseHandle(item)
        else:
            item.close()


def _acquire_windows(name: str) -> bool:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    ctypes.set_last_error(0)
    handle = kernel32.CreateMutexW(None, False, "Local\\" + name)
    error = ctypes.get_last_error()
    if not handle:
        # Access denied = the mutex exists and belongs to a copy running with higher rights.
        # Any other failure: do not block the monitor from starting.
        return error != _ERROR_ACCESS_DENIED
    if error == _ERROR_ALREADY_EXISTS:
        kernel32.CloseHandle(handle)
        return False
    _held.append(handle)
    return True


def _lock_file(name: str) -> str:
    return os.path.join(tempfile.gettempdir(), name + ".lock")


def _acquire_posix(name: str) -> bool:
    import fcntl

    fh = open(_lock_file(name), "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return False
    _held.append(fh)
    return True


def notify_already_running(title: str = "EverydayAI-Shield") -> None:
    """Tell the user a copy is already running: console text if there is one, else a message box."""
    message = "EverydayAI-Shield is already running. Look for its tray icon, or stop the running copy first."
    if sys.stderr is not None:
        print(message, file=sys.stderr)
    elif os.name == "nt":
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, message, title, 0x40)