"""Starts one Windows program with administrator rights and waits for it. Windows shows its own question; Shield itself keeps normal rights."""
from __future__ import annotations

import sys

DECLINED = 1223                                           # ERROR_CANCELLED: the owner said no to Windows' question
WAIT_MS = 60_000


class Declined(Exception):
    """The owner did not give administrator rights."""


def system_folder() -> str:
    """Windows' own answer, not the environment, which any program can change."""
    if sys.platform != "win32":
        raise OSError("Windows only")
    import ctypes
    text = ctypes.create_unicode_buffer(260)
    if not ctypes.windll.kernel32.GetSystemDirectoryW(text, 260):
        raise ctypes.WinError()
    return text.value


def run(program: str, parameters: str) -> int:
    """-> the program's exit code. Raises Declined, or OSError when it did not start or did not end in time."""
    if sys.platform != "win32":
        raise OSError("Windows only")
    import ctypes
    from ctypes import wintypes

    class Info(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG), ("hwnd", wintypes.HWND), ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR),
                    ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                    ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD),
                    ("hIcon", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]

    shell, kernel, ole = ctypes.WinDLL("shell32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True), ctypes.OleDLL("ole32")
    shell.ShellExecuteExW.argtypes = [ctypes.POINTER(Info)]
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    info = Info(cbSize=ctypes.sizeof(Info), fMask=0x40 | 0x100, lpVerb="runas", lpFile=program, lpParameters=parameters, nShow=0)     # keep the process handle, no early return, hidden
    started = False
    try:
        ole.CoInitializeEx(None, 0x2 | 0x4)
        started = True
    except OSError:
        pass                                              # this thread has it already, in another mode
    try:
        if not shell.ShellExecuteExW(ctypes.byref(info)):
            code = ctypes.get_last_error()
            if code == DECLINED:
                raise Declined
            raise ctypes.WinError(code)
    finally:
        if started:
            ctypes.WinDLL("ole32").CoUninitialize()
    try:
        if kernel.WaitForSingleObject(info.hProcess, WAIT_MS) != 0:
            raise TimeoutError("the program did not end in time")
        code = wintypes.DWORD()
        kernel.GetExitCodeProcess(info.hProcess, ctypes.byref(code))
        return code.value
    finally:
        kernel.CloseHandle(info.hProcess)
