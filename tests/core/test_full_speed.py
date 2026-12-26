"""Shield asks Windows not to slow it down when its window is not visible."""
import os
import subprocess
import sys

import pytest

import full_speed


def test_elsewhere_and_with_a_wrong_handle_it_says_no(monkeypatch):
    assert full_speed.ask(0) is False and full_speed.ask("odd") is False
    monkeypatch.setattr(full_speed.os, "name", "posix")
    assert full_speed.ask() is False


@pytest.mark.real_windows
@pytest.mark.skipif(os.name != "nt", reason="only Windows")
def test_windows_takes_the_answer_for_this_program_and_for_a_child():
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32")
    k.GetCurrentProcess.restype = wintypes.HANDLE
    k.GetProcessInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]

    def state(handle):
        s = (wintypes.ULONG * 3)(1, 0, 0)
        assert k.GetProcessInformation(handle, full_speed.POWER_THROTTLING, ctypes.byref(s), ctypes.sizeof(s))
        return s[1], s[2]
    assert full_speed.ask() is True and state(k.GetCurrentProcess()) == (full_speed.EXECUTION_SPEED, 0)
    child = subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE, creationflags=0x08000000)
    try:
        assert state(int(child._handle)) == (0, 0)                                               # a child does not take it over
        assert full_speed.ask(child._handle) is True and state(int(child._handle)) == (full_speed.EXECUTION_SPEED, 0)
    finally:
        child.kill()
        child.communicate()
