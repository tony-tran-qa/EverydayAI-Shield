"""Which program file is behind a process number, also for a service that runs with more rights than Shield.

Windows hides the path of such a process from an ordinary program, but its service manager tells everybody which service has which process number, and the registry says which
file that service starts. Only an administrator can change either of them. So nothing here needs administrator rights, starts another program or uses the network.
"""
from __future__ import annotations

import os
import re

SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
CORE = {"svchost.exe", "lsass.exe", "wininit.exe", "services.exe", "smss.exe", "csrss.exe", "winlogon.exe", "spoolsv.exe", "dashost.exe", "runtimebroker.exe", "searchindexer.exe"}
ALWAYS_A_SERVICE = {"svchost.exe", "spoolsv.exe"}
PROTECTED = ("%SystemRoot%", "%ProgramFiles%", "%ProgramFiles(x86)%", r"%ProgramData%\Microsoft\Windows Defender")        # an ordinary program cannot write there


def image_path(text: str, env=None) -> str:
    """The program file in a service's ImagePath: '"C:\\a b\\x.exe" -k y', '%SystemRoot%\\system32\\svchost.exe -k z', '\\SystemRoot\\x.exe'."""
    env = os.environ if env is None else env
    text = str(text or "").strip()
    m = re.match(r'"([^"]+)"', text) or re.match(r"(.+?\.exe)(?=\s|$)", text, re.I)
    path = (m[1] if m else text).removeprefix("\\??\\")
    root = env.get("SystemRoot") or r"C:\Windows"
    path = re.sub(r"^\\SystemRoot(?=\\)", lambda _m: root, path, flags=re.I)
    path = re.sub(r"^system32(?=\\)", lambda _m: root + r"\System32", path, flags=re.I)
    return expand(path, env)


def expand(path: str, env) -> str:
    known = {k.lower(): v for k, v in env.items()}
    return re.sub(r"%([^%]+)%", lambda m: known.get(m[1].lower(), m[0]), path)


def _running_services() -> list:
    """[(service name, process number)], from the service manager. OSError when it does not answer."""
    import ctypes
    from ctypes import wintypes

    class Row(ctypes.Structure):
        _fields_ = [("name", wintypes.LPWSTR), ("display", wintypes.LPWSTR), *((f, wintypes.DWORD) for f in ("type", "state", "controls", "exit", "exit2", "check", "wait", "pid", "flags"))]
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    api.OpenSCManagerW.restype = wintypes.HANDLE
    api.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    api.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    api.EnumServicesStatusExW.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, *[ctypes.POINTER(wintypes.DWORD)] * 3, wintypes.LPCWSTR]
    manager = api.OpenSCManagerW(None, None, 4)                                                       # only list
    if not manager:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size, count = 256 * 1024, wintypes.DWORD()
        for _ in range(4):
            space, needed, resume = ctypes.create_string_buffer(size), wintypes.DWORD(), wintypes.DWORD()
            if api.EnumServicesStatusExW(manager, 0, 0x30, 1, space, size, ctypes.byref(needed), ctypes.byref(count), ctypes.byref(resume), None):     # services that run now
                rows = ctypes.cast(space, ctypes.POINTER(Row))
                return [(rows[i].name, rows[i].pid) for i in range(count.value) if rows[i].pid]
            if ctypes.get_last_error() != 234:                                                        # more data
                break
            size += needed.value + 64 * 1024
        raise ctypes.WinError(ctypes.get_last_error())
    finally:
        api.CloseServiceHandle(manager)


def _service_file(name: str) -> str:
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"{SERVICES_KEY}\{name}") as key:
        return str(winreg.QueryValueEx(key, "ImagePath")[0])


def _process_file(pid: int):
    """The path of a process that this user may ask, else None. ProcessLookupError when it has ended."""
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.restype = wintypes.HANDLE
    k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = k.OpenProcess(0x1000, False, pid)                                                        # limited information
    if not handle:
        if ctypes.get_last_error() == 87:                                                             # no such process number
            raise ProcessLookupError(pid)
        return None
    try:
        text, size = ctypes.create_unicode_buffer(32768), wintypes.DWORD(32768)
        return text.value if k.QueryFullProcessImageNameW(handle, 0, text, ctypes.byref(size)) else None
    finally:
        k.CloseHandle(handle)


class Owners:
    """One look at this PC. The list of services is read when it is needed for the first time."""

    def __init__(self, running=_running_services, service_file=_service_file, process_file=_process_file, env=None):
        self._running, self._service_file, self._process_file = running, service_file, process_file
        self.env = os.environ if env is None else env
        self._services = None

    def services(self, again=False):
        """{process number: {files}}; {} when the service manager gives no answer."""
        if self._services is None or again:
            out: dict = {}
            try:
                for name, pid in self._running():
                    try:
                        out.setdefault(pid, set()).add(image_path(self._service_file(name), self.env))
                    except OSError:
                        out.setdefault(pid, set())                                # it is a service, but its file is not known
            except (OSError, AttributeError, ImportError):
                out = {}
            self._services = out
        return self._services

    def file(self, pid) -> str:
        """The program file of this process number, or "" when it cannot be known."""
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return ""
        try:
            path = self._process_file(pid)
        except (OSError, AttributeError, ImportError):
            path = None
        if path:
            return path
        files = self.services().get(pid) or set()
        return next(iter(files)) if len(files) == 1 or len({f.lower() for f in files}) == 1 else ""

    def _norm(self, path):
        return re.sub(r"\\+", r"\\", path.replace("/", "\\")).lower()

    def at_home(self, name: str, path: str) -> bool:
        """Is this the place where the program with this name belongs? A part of Windows: its own folder. Others: a folder that an ordinary program cannot write to."""
        here, name = self._norm(path), name.lower()
        if ".." in here.split("\\") or not here.endswith("\\" + name):
            return False
        if name in CORE:
            return here == self._norm(expand(rf"%SystemRoot%\System32\{name}", self.env))
        return any(here.startswith(home + "\\") for home in (self._norm(expand(p, self.env)) for p in PROTECTED) if "%" not in home)

    def judge(self, name: str, pid) -> tuple:
        """("ok" | "wrong" | "no service" | "unknown", the path) for a process that has the name of a part of Windows or of another trusted program."""
        path = self.file(pid)
        if path:
            return ("ok" if self.at_home(name, path) else "wrong"), path
        if name.lower() in ALWAYS_A_SERVICE and self.services() and int(pid) not in self.services() and int(pid) not in self.services(again=True) and not self._ended(int(pid)):
            return "no service", ""
        return "unknown", ""

    def _ended(self, pid) -> bool:
        try:
            self._process_file(pid)
        except ProcessLookupError:
            return True
        except (OSError, AttributeError, ImportError):
            pass
        return False

    def genuine_service(self, name: str) -> bool:
        """Does a service with this program file run now, and is that file the one of Windows?"""
        files = {f for found in self.services().values() for f in found if self._norm(f).endswith("\\" + name.lower())}
        return bool(files) and all(self.at_home(name, f) for f in files)
