"""What Windows itself knows about a running process: its program file, how it was started, in which folder, and since when. Read-only.

A process can say anything about itself. This is asked of Windows and not of the process, so another check can rely on it (products/permits.py).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Facts:
    program: str                                      # full path of the program file
    started_with: tuple                               # the parts of its command line
    folder: str                                       # its working folder; "" for a program that runs as administrator while this one does not
    since: float                                      # when it was started, in seconds as time.time()


def facts(pid) -> Facts | None:
    """None when there is no such process any more, or Windows does not let us look at it."""
    if os.name != "nt":
        return None
    try:
        return _ask(int(pid))
    except (OSError, ValueError, UnicodeError):
        return None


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


def _ask(pid: int) -> Facts:
    import ctypes
    from ctypes import wintypes as w
    k, n, s = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.WinDLL("ntdll"), ctypes.WinDLL("shell32", use_last_error=True)
    size, void = ctypes.c_size_t, ctypes.c_void_p
    k.OpenProcess.restype, k.OpenProcess.argtypes = w.HANDLE, [w.DWORD, w.BOOL, w.DWORD]
    k.CloseHandle.argtypes = [w.HANDLE]
    k.QueryFullProcessImageNameW.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
    k.GetProcessTimes.argtypes = [w.HANDLE] + [ctypes.POINTER(w.FILETIME)] * 4
    k.ReadProcessMemory.argtypes = [w.HANDLE, void, void, size, ctypes.POINTER(size)]
    k.LocalFree.argtypes = [void]
    n.NtQueryInformationProcess.argtypes = [w.HANDLE, ctypes.c_int, void, w.ULONG, ctypes.POINTER(w.ULONG)]
    s.CommandLineToArgvW.restype, s.CommandLineToArgvW.argtypes = ctypes.POINTER(w.LPWSTR), [w.LPCWSTR, ctypes.POINTER(ctypes.c_int)]

    def check(ok):
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())

    h = k.OpenProcess(0x1000 | 0x0010, False, pid)                        # ask for facts, and read; nothing that changes the process
    may_read = bool(h)
    h = h or k.OpenProcess(0x1000, False, pid)                            # one that runs as administrator: facts only
    check(h)
    try:
        def read(address, count) -> bytes:
            space, got = ctypes.create_string_buffer(count), size()
            check(k.ReadProcessMemory(h, address, space, count, ctypes.byref(got)) and got.value == count)
            return space.raw

        def number(address) -> int:
            return int.from_bytes(read(address, 8), "little")

        def working_folder() -> str:
            basic = (ctypes.c_uint64 * 6)()
            if n.NtQueryInformationProcess(h, 0, ctypes.byref(basic), ctypes.sizeof(basic), None) != 0 or not basic[1]:
                raise OSError("Windows does not say")
            at = number(basic[1] + 0x20) + 0x38                          # in the block with what the process was started with
            length = int.from_bytes(read(at, 2), "little")
            return read(number(at + 8), length).decode("utf-16-le") if length else ""

        def command_line() -> str:
            need, space = w.ULONG(), ctypes.create_string_buffer(66000)
            if n.NtQueryInformationProcess(h, 60, space, len(space), ctypes.byref(need)) != 0:
                raise OSError("Windows does not say")
            length = int.from_bytes(space.raw[:2], "little")
            return space.raw[16:16 + length].decode("utf-16-le")         # the text comes right after its length

        if ctypes.sizeof(void) != 8:
            raise OSError("only on 64-bit Windows")
        name, long = ctypes.create_unicode_buffer(32768), w.DWORD(32768)
        check(k.QueryFullProcessImageNameW(h, 0, name, ctypes.byref(long)))
        times = [w.FILETIME() for _ in range(4)]
        check(k.GetProcessTimes(h, *map(ctypes.byref, times)))
        folder, line = working_folder() if may_read else "", command_line()
        count = ctypes.c_int()
        parts = s.CommandLineToArgvW(line or name.value, ctypes.byref(count))
        check(parts)
        try:
            words = tuple(parts[i] for i in range(count.value))
        finally:
            k.LocalFree(parts)
        ticks = (times[0].dwHighDateTime << 32) + times[0].dwLowDateTime
        return Facts(name.value, words, folder, ticks / 1e7 - 11644473600)
    finally:
        k.CloseHandle(h)


# ---- which code is it?

_VALUE = ("-W", "-X", "--check-hash-based-pycs")
_OTHER_PATH = "IP"                                    # with these Python does not look in the working folder


def code_of(one: Facts) -> Path | None:
    """The file that was started: the program itself, or for Python the script or the module's file. None when that cannot be told for certain."""
    program = Path(one.program)
    if not program.name.lower().startswith("py"):
        return program
    words, plain = list(one.started_with[1:]), True
    while words:
        word = words.pop(0)
        if word in _VALUE:
            words = words[1:]
        elif word == "-m" and words:
            return _module(one, words[0]) if plain else None
        elif word == "-":                                                 # the code comes in from another program
            return None
        elif word.startswith("--"):
            continue
        elif word.startswith("-"):
            if not word[1:].isalpha() or any(c in word for c in "cm"):    # code in the command line itself, or switches written together
                if word[1:2] not in "WX":
                    return None
            plain = plain and not any(c in word for c in _OTHER_PATH)
        else:
            return _file(one, Path(word))
    return None


def _file(one: Facts, path: Path) -> Path | None:
    if not path.is_absolute():
        if not one.folder:
            return None
        path = Path(one.folder) / path
    if path.is_dir():
        path = path / "__main__.py"
    return path if path.is_file() else None


def _module(one: Facts, name: str) -> Path | None:
    if not one.folder or not all(p.isidentifier() for p in name.split(".")):
        return None
    base = Path(one.folder).joinpath(*name.split("."))
    package, single = base / "__main__.py", base.with_name(base.name + ".py")
    return package if (base / "__init__.py").is_file() and package.is_file() else single if single.is_file() and not base.is_dir() else None


def belongs_to(one: Facts | None, folder: str) -> bool:
    """Was this process started from code in this folder? Links are followed, so a link into the folder is no way in."""
    code = code_of(one) if one else None
    if code is None or not folder or not os.path.isabs(folder):
        return False
    try:
        inside, home = (os.path.normcase(os.path.realpath(p)) for p in (code, folder))
        return os.path.commonpath([inside, home]) == home and inside != home
    except (OSError, ValueError):
        return False
