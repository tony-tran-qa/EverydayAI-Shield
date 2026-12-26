"""Does a running process have administrator rights? Windows is asked, not the process. Read-only."""
from __future__ import annotations

import os


def elevated(pid) -> bool | None:
    """Does this process have administrator rights? None when Windows does not say; for a program of this user that means nearly always yes."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes as w
    k, a = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("advapi32", use_last_error=True)
    k.OpenProcess.restype, k.OpenProcess.argtypes = w.HANDLE, [w.DWORD, w.BOOL, w.DWORD]
    k.CloseHandle.argtypes = [w.HANDLE]
    a.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
    a.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)]
    process = k.OpenProcess(0x1000, False, int(pid))
    if not process:
        return None
    try:
        token, answer, size = w.HANDLE(), w.DWORD(), w.DWORD()
        if not a.OpenProcessToken(process, 8, ctypes.byref(token)):                              # 8: only ask
            return None
        try:
            return bool(answer.value) if a.GetTokenInformation(token, 20, ctypes.byref(answer), 4, ctypes.byref(size)) else None        # 20: TokenElevation
        finally:
            k.CloseHandle(token)
    finally:
        k.CloseHandle(process)
