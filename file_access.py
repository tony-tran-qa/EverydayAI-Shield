"""Who can open a file? Reads the permissions Windows keeps for a file and says which other accounts may read or change it.

Only the permissions are read, never the content of the file. The answer comes from the file's own entries, so it does not prove that somebody
opened it. `others` is plain text work on the permission string (SDDL) and runs anywhere; `sddl` and `user_sid` need Windows.
"""
from __future__ import annotations

import glob
import os
import re
import sys

READ, CHANGE = 0x1, 0x2 | 0x4 | 0x10000 | 0x40000 | 0x80000      # change: write, append, delete, new permissions, new owner
RIGHTS = {"FA": 0x1F01FF, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200A0, "GA": 0x1F01FF, "GR": 0x120089, "GW": 0x120116, "GX": 0x1200A0,
          "CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80, "CR": 0x100,
          "SD": 0x10000, "RC": 0x20000, "WD": 0x40000, "WO": 0x80000}
GENERIC = {0x10000000: 0x1F01FF, 0x80000000: 0x120089, 0x40000000: 0x120116}
EVERYONE = "WD"
# Windows itself and the administrators can open every file anyway; CO, CG and OW stand for the owner; AC and S-1-15 (app packages) only narrow what the user may do
TRUSTED = ("SY", "BA", "LA", "DA", "EA", "CO", "CG", "OW", "AC")
TRUSTED_SIDS = ("S-1-5-5-", "S-1-15-", "S-1-5-80-956008885-")     # this sign-in, app packages, TrustedInstaller
NAMES = {"WD": "every account", "BU": "every user of this PC", "AU": "every signed-in account", "IU": "everyone signed in at this PC", "AN": "anonymous visitors",
         "BG": "guests", "LG": "the guest account", "NU": "network users"}
_SID = r"(S-[0-9-]+|[A-Z]{2})"
_SHAPE = re.compile(rf"(?:O:{_SID})?(?:G:{_SID})?(?:D:([^(]*)(\(.*\))?)?", re.S)


def expand(pattern: str, env, keep=glob.escape) -> str:
    """The pattern with its %NAMES% filled in, '' when one of them is not set. What a name stands for is never read as a pattern."""
    names = {k.upper(): v for k, v in env.items()}
    parts = re.split(r"%([^%]+)%", str(pattern))
    values = [names.get(n.upper(), "") for n in parts[1::2]]
    if not all(values):
        return ""
    return "".join(a + b for a, b in zip([p.replace("\\", os.sep) for p in parts[::2]], [keep(v) for v in values] + [""]))


def name(sid: str) -> str:
    return NAMES.get(sid) or f"another account or group ({sid if len(sid) == 2 else 'number ' + sid.rsplit('-', 1)[-1]})"


def _mask(text: str) -> int:
    if text[:2].lower() == "0x" or text.isdigit():
        mask = int(text, 0)
        for bit, means in GENERIC.items():
            mask |= means if mask & bit else 0
        return mask
    mask = 0
    for i in range(0, len(text), 2):
        mask |= RIGHTS.get(text[i:i + 2], 0)
    return mask


def _entries(text: str):
    """The parts between the outer brackets. A condition inside an entry has brackets of its own."""
    depth = start = 0
    for i, c in enumerate(text):
        if c == "(":
            depth += 1
            start = i + 1 if depth == 1 else start
        elif c == ")":
            depth -= 1
            if depth == 0:
                yield text[start:i]


def others(text: str, user: str) -> list:
    """[(account, "read" | "change" | "read and change" | "own")] for every account that is neither `user`, Windows nor an administrator."""
    shape = _SHAPE.fullmatch(text)
    if shape is None:
        raise ValueError("the permissions have an unknown form")
    owner, _group, flags, entries = shape.groups()

    def trusted(sid):
        return sid == user or sid in TRUSTED or sid.startswith(TRUSTED_SIDS)

    out = [(owner, "own")] if owner and not trusted(owner) else []
    if flags is None or "NO_ACCESS_CONTROL" in flags:
        return out + [(EVERYONE, "read and change")]              # no list at all means that everyone may do everything
    allowed, denied = {}, {}
    for entry in _entries(entries or ""):
        kind, inherit, rights, _object, _inherited, sid = entry.split(";", 6)[:6]
        if "IO" in [inherit[i:i + 2] for i in range(0, len(inherit), 2)]:
            continue                                              # only for files made later, not for this one
        mask = _mask(rights)
        if kind == "D":
            denied[sid] = denied.get(sid, 0) | mask
        elif kind in ("A", "XA"):
            allowed[sid] = allowed.get(sid, 0) | (mask & ~denied.get(sid, 0) & ~denied.get(EVERYONE, 0))
    for sid, mask in allowed.items():
        can = [word for word, bits in (("read", READ), ("change", CHANGE)) if mask & bits]
        if can and not trusted(sid):
            out.append((sid, " and ".join(can)))
    return out


# ---- Windows

def _api():
    if sys.platform != "win32":
        raise OSError("file permissions of this kind exist on Windows only")
    import ctypes
    from ctypes import wintypes
    adv, kernel = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    p = ctypes.POINTER
    adv.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, *[ctypes.c_void_p] * 4, p(ctypes.c_void_p)]
    adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, p(ctypes.c_void_p), ctypes.c_void_p]
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, p(wintypes.HANDLE)]
    adv.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, p(wintypes.DWORD)]
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, p(ctypes.c_void_p)]
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    return ctypes, wintypes, adv, kernel


def sddl(path) -> str:
    """Owner and permission list of a file as text. OSError when Windows does not give them."""
    ctypes, _types, adv, kernel = _api()
    what, descriptor, text = 0x1 | 0x4, ctypes.c_void_p(), ctypes.c_void_p()          # owner and list
    code = adv.GetNamedSecurityInfoW(str(path), 1, what, None, None, None, None, ctypes.byref(descriptor))
    if code:
        raise ctypes.WinError(code)
    try:
        if not adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, what, ctypes.byref(text), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return ctypes.wstring_at(text.value)
    finally:
        kernel.LocalFree(text)
        kernel.LocalFree(descriptor)


def user_sid() -> str:
    """The account this program runs as."""
    ctypes, types, adv, kernel = _api()
    token, size, text = types.HANDLE(), types.DWORD(), ctypes.c_void_p()
    if not adv.OpenProcessToken(kernel.GetCurrentProcess(), 0x8, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        data = ctypes.create_string_buffer(size.value)
        if not adv.GetTokenInformation(token, 1, data, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not adv.ConvertSidToStringSidW(ctypes.c_void_p.from_buffer(data), ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.wstring_at(text.value)
        finally:
            kernel.LocalFree(text)
    finally:
        kernel.CloseHandle(token)
