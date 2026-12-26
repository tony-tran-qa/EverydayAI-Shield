"""Windows 11 slows a program down whose window is not visible (minimised, covered or in the tray), and what it starts as well: measured here, 7 times slower after
12 seconds. For Shield that means scans of several minutes, and a window that reacts late when it is opened again. A program can ask Windows not to do that.
It asks for itself and for each program it starts, because a started program does not take over the answer.
Documented: SetProcessInformation, ProcessPowerThrottling, execution speed under own control and off. Nothing is changed in Windows; it ends with the program."""
from __future__ import annotations

import os

POWER_THROTTLING, EXECUTION_SPEED = 4, 1


def ask(handle=None) -> bool:
    """Full speed for the program with this handle, or for this program. Never raises: without it everything works, only slower."""
    if os.name != "nt":
        return False
    try:
        import ctypes
        from ctypes import wintypes
        k = ctypes.WinDLL("kernel32")
        k.GetCurrentProcess.restype = wintypes.HANDLE
        k.SetProcessInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        state = (wintypes.ULONG * 3)(1, EXECUTION_SPEED, 0)                       # version, what is under own control, what is throttled
        return bool(k.SetProcessInformation(k.GetCurrentProcess() if handle is None else int(handle), POWER_THROTTLING, ctypes.byref(state), ctypes.sizeof(state)))
    except (OSError, AttributeError, TypeError, ValueError):
        return False
