"""Three things that Windows knows about your PC, asked without starting a program: is it locked, was something new copied, and how long has it been awake.

While the PC is locked, Windows lets nobody read the clipboard. A check that needs it says so, and does not report an error.
Documented: WTSQuerySessionInformation with WTSSessionInfoEx (SessionFlags 0 = locked, 1 = not locked) and GetClipboardSequenceNumber. Nothing here reads what was copied.
"""
from __future__ import annotations

import os
import time

SESSION_INFO_EX, THIS_SESSION, FLAGS_AT = 25, 0xFFFFFFFF, 4          # SessionFlags is the fifth number: the level, 4 bytes of room, the session, its state, its flags


def _flags():
    import ctypes
    from ctypes import wintypes
    api = ctypes.WinDLL("wtsapi32", use_last_error=True)
    api.WTSQuerySessionInformationW.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD)]
    api.WTSFreeMemory.argtypes, api.WTSFreeMemory.restype = [ctypes.c_void_p], None
    answer, size = ctypes.c_void_p(), wintypes.DWORD()
    if not api.WTSQuerySessionInformationW(None, THIS_SESSION, SESSION_INFO_EX, ctypes.byref(answer), ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        numbers = ctypes.cast(answer, ctypes.POINTER(ctypes.c_int32))
        return numbers[FLAGS_AT] if size.value >= 4 * (FLAGS_AT + 1) and numbers[0] == 1 else None
    finally:
        api.WTSFreeMemory(answer)


def locked(ask=_flags) -> bool:
    """True only when Windows says so. No answer is not "locked": then the check reports what it could not do."""
    if os.name != "nt":
        return False
    try:
        return ask() == 0
    except (OSError, AttributeError, ValueError):
        return False


def copies() -> int:
    """A number that is another one after each copy; 0 when Windows does not say."""
    if os.name != "nt":
        return 0
    try:
        import ctypes
        return ctypes.WinDLL("user32").GetClipboardSequenceNumber()
    except (OSError, AttributeError):
        return 0


def awake() -> float:
    """Seconds that the PC has been awake since Windows started; the time in which it slept is left out (QueryUnbiasedInterruptTime). Only good for comparing two of them."""
    if os.name == "nt":
        try:
            import ctypes
            ticks = ctypes.c_ulonglong()
            if ctypes.WinDLL("kernel32").QueryUnbiasedInterruptTime(ctypes.byref(ticks)):
                return ticks.value / 1e7
        except (OSError, AttributeError):
            pass
    return time.monotonic()
