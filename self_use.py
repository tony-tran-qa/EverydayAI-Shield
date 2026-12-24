"""What this program itself uses: processor, memory, handles, threads. Read from Windows; on another system only the process number is known."""
from __future__ import annotations

import os
import threading
import time

MB = 1024 * 1024


def snapshot() -> dict:
    """{"pid", "cpu", "memory", "private", "handles", "threads"}: seconds, bytes, numbers. None where it is not known."""
    out = {"pid": os.getpid(), "cpu": time.process_time(), "memory": None, "private": None, "handles": None, "threads": threading.active_count()}
    if os.name != "nt":
        return out
    import ctypes
    from ctypes import wintypes

    class Memory(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in ("peak", "working", "a", "b", "c", "d", "pagefile", "peak_pagefile", "private")]
    k, p = ctypes.WinDLL("kernel32"), ctypes.WinDLL("psapi")
    k.GetCurrentProcess.restype = wintypes.HANDLE
    k.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    p.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
    me, memory, handles = k.GetCurrentProcess(), Memory(), wintypes.DWORD()
    memory.cb = ctypes.sizeof(memory)
    if p.GetProcessMemoryInfo(me, ctypes.byref(memory), memory.cb):
        out["memory"], out["private"] = memory.working, memory.private
    if k.GetProcessHandleCount(me, ctypes.byref(handles)):
        out["handles"] = handles.value
    return out


class Meter:
    """The share of one processor core is measured since the reading before, or since the Meter was made."""

    def __init__(self, look=snapshot, clock=time.monotonic):
        self._look, self._clock = look, clock
        self._cpu, self._at = look()["cpu"], clock()

    def read(self) -> dict:
        now, at = self._look(), self._clock()
        share = 100 * (now["cpu"] - self._cpu) / (at - self._at) if at > self._at else 0.0
        self._cpu, self._at = now["cpu"], at
        mb = {n: None if now[n] is None else round(now[n] / MB, 1) for n in ("memory", "private")}
        return {"pid": now["pid"], "cpu_percent": round(share, 1), "memory_mb": mb["memory"], "private_mb": mb["private"], "handles": now["handles"], "threads": now["threads"]}


def describe(row: dict) -> str:
    def text(name, unit=""):
        return "not known" if row[name] is None else f"{row[name]}{unit}"
    return (f"process {row['pid']}, processor {row['cpu_percent']}% of one core, memory {text('memory_mb', ' MB')} ({text('private_mb', ' MB')} private), "
            f"{text('handles')} handles, {row['threads']} Python threads")
