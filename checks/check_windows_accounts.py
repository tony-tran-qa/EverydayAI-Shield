"""
Check: windows_accounts
Did somebody add a way into this PC? A new Windows account, a new administrator, or a new person who may sign in from another PC is often the first thing an intruder makes,
and an AI agent with administrator rights could make one as well.

FAIL - there is an administrator that you have not accepted.
WARN - there is a new account that is switched on, or a new one that may use Remote Desktop.
PASS - all are the ones from the first look, or accepted by you. The first look writes them down and lists them: read that list once.
ERROR - the accounts or the list could not be read. SKIP - not Windows.

Reads names, not passwords. No administrator rights, no program started, nothing changed. The list is in history\\windows_accounts.json.

Settings (config.json -> checks -> windows_accounts): enabled, severity (HIGH).
"""
from __future__ import annotations

import json
import os
from datetime import date
from pathlib import Path

import review
from engine import CheckResult

CHECK_ID = "windows_accounts"
STATE = Path(__file__).resolve().parent.parent / "history" / "windows_accounts.json"
GROUPS = {"admin": "S-1-5-32-544", "remote": "S-1-5-32-555"}           # Administrators, Remote Desktop Users: the names are translated, the numbers are not
TEXT = {"user": "New Windows account", "admin": "New administrator", "remote": "May sign in by Remote Desktop"}
WORDS = {"ask": "Did you or a program of yours add this?", "accept": "Accept", "refuse": "Leave out", "reason": "Reason (needed):", "accept_needs_reason": True}
_open = {"new": 0}


def on_windows() -> bool:
    return os.name == "nt"


# ---- reading Windows

def _api():
    import ctypes
    from ctypes import wintypes as w
    net, adv = ctypes.WinDLL("netapi32"), ctypes.WinDLL("advapi32", use_last_error=True)
    dwords, void = ctypes.POINTER(w.DWORD), ctypes.c_void_p
    net.NetUserEnum.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.POINTER(void), w.DWORD, dwords, dwords, dwords]
    net.NetLocalGroupGetMembers.argtypes = [w.LPCWSTR, w.LPCWSTR, w.DWORD, ctypes.POINTER(void), w.DWORD, dwords, dwords, ctypes.POINTER(ctypes.c_size_t)]
    net.NetApiBufferFree.argtypes = [void]
    adv.ConvertStringSidToSidW.argtypes = [w.LPCWSTR, ctypes.POINTER(void)]
    adv.ConvertSidToStringSidW.argtypes = [void, ctypes.POINTER(void)]
    adv.LookupAccountSidW.argtypes = [w.LPCWSTR, void, w.LPWSTR, dwords, w.LPWSTR, dwords, dwords]
    ctypes.windll.kernel32.LocalFree.argtypes = [void]
    return ctypes, w, net, adv


def _read_users() -> dict:
    """{number of the account: (name, is it switched on)} of the accounts of this PC."""
    ctypes, w, net, _adv = _api()

    class Row(ctypes.Structure):
        _fields_ = [("name", w.LPWSTR), ("full", w.LPWSTR), ("comment", w.LPWSTR), ("flags", w.DWORD), ("number", w.DWORD)]
    out, resume = {}, w.DWORD()
    while True:
        space, read, total = ctypes.c_void_p(), w.DWORD(), w.DWORD()
        code = net.NetUserEnum(None, 20, 2, ctypes.byref(space), 0xFFFFFFFF, ctypes.byref(read), ctypes.byref(total), ctypes.byref(resume))
        try:
            if code not in (0, 234):
                raise OSError(f"the accounts, code {code}")
            rows = ctypes.cast(space, ctypes.POINTER(Row))
            out.update({str(rows[i].number): (rows[i].name, not rows[i].flags & 2) for i in range(read.value)})
        finally:
            if space:
                net.NetApiBufferFree(space)
        if code == 0:
            return out


def _group_name(ctypes, w, adv, number):
    """The name of a group in the language of this Windows, or None when this Windows does not have it."""
    sid = ctypes.c_void_p()
    if not adv.ConvertStringSidToSidW(number, ctypes.byref(sid)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        name, place, kind = ctypes.create_unicode_buffer(300), ctypes.create_unicode_buffer(300), w.DWORD()
        a, b = w.DWORD(300), w.DWORD(300)
        if adv.LookupAccountSidW(None, sid, name, ctypes.byref(a), place, ctypes.byref(b), ctypes.byref(kind)):
            return name.value
        if ctypes.get_last_error() == 1332:                                # there is no such name
            return None
        raise ctypes.WinError(ctypes.get_last_error())
    finally:
        ctypes.windll.kernel32.LocalFree(sid)


def _read_group(number) -> dict:
    """{SID: name} of the members of a group. {} when this Windows does not have the group."""
    ctypes, w, net, adv = _api()

    class Row(ctypes.Structure):
        _fields_ = [("sid", ctypes.c_void_p), ("use", ctypes.c_int), ("name", w.LPWSTR)]
    group = _group_name(ctypes, w, adv, number)
    if group is None:
        return {}
    out, resume = {}, ctypes.c_size_t()
    while True:
        space, read, total = ctypes.c_void_p(), w.DWORD(), w.DWORD()
        code = net.NetLocalGroupGetMembers(None, group, 2, ctypes.byref(space), 0xFFFFFFFF, ctypes.byref(read), ctypes.byref(total), ctypes.byref(resume))
        try:
            if code in (1376, 2220):                                       # no such group (Windows Home has no group for Remote Desktop)
                return {}
            if code not in (0, 234):
                raise OSError(f"the members of a group, code {code}")
            rows = ctypes.cast(space, ctypes.POINTER(Row))
            for i in range(read.value):
                text = ctypes.c_void_p()
                if not adv.ConvertSidToStringSidW(rows[i].sid, ctypes.byref(text)):
                    raise ctypes.WinError(ctypes.get_last_error())
                sid = ctypes.wstring_at(text)
                ctypes.windll.kernel32.LocalFree(text)
                out[sid] = (rows[i].name or "").rpartition("\\")[2] or sid            # an account that is gone has only a number
        finally:
            if space:
                net.NetApiBufferFree(space)
        if code == 0:
            return out


def look() -> dict:
    """{key: name}: "user|1001", "admin|S-1-5-...", "remote|S-1-5-...". Accounts that are switched off are not in it. OSError when something cannot be read."""
    found = {f"user|{number}": name for number, (name, on) in _read_users().items() if on}
    for kind, number in GROUPS.items():
        found.update({f"{kind}|{sid}": name for sid, name in _read_group(number).items()})
    return found


# ---- the list

def load(path=None):
    """{key: {"name", "reason", "date"}}, or None when there is no list yet. ReviewError when it is damaged: a new one would accept whoever is there now."""
    try:
        known = json.loads(Path(path or STATE).read_text(encoding="utf-8"))["known"]
        if not isinstance(known, dict) or not known or not all(isinstance(v, dict) for v in known.values()):
            raise ValueError
        return known
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise review.ReviewError(f"The list of accounts cannot be read ({type(exc).__name__}). To start again, move {STATE.name} away from the history folder; then look at every account it lists.") from exc


def save(known) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_name(STATE.name + ".tmp")
    tmp.write_text(json.dumps({"known": known}, indent=1, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, STATE)


def _names(found, kind) -> str:
    return ", ".join(sorted(name for key, name in found.items() if key.startswith(kind + "|"))) or "none"


def _new(found, known) -> list:
    """[(key, name)], administrators first."""
    order = {"admin": 0, "remote": 1, "user": 2}
    return sorted(((k, n) for k, n in found.items() if k not in known), key=lambda x: (order[x[0].split("|")[0]], x[1]))


def run(config: dict) -> CheckResult:
    severity = (config.get("checks", {}).get(CHECK_ID) or {}).get("severity", "HIGH")
    _open["new"] = 0
    if not on_windows():
        return CheckResult(CHECK_ID, "SKIP", severity, "Only on Windows")
    try:
        found, known = look(), load()
        if not any(k.startswith("admin|") for k in found):                 # every Windows has one, so this is no answer
            raise OSError("no administrator was listed")
        if known is None:
            known = {k: {"name": n, "reason": "there at the first look", "date": date.today().isoformat()} for k, n in found.items()}
            save(known)
            first = ["This is the first look. Read the names once: from now on only new ones are reported"]
        else:
            first = []
            left = {k: v for k, v in known.items() if k in found}
            if left != known and left:                                      # one that is gone and comes back is new again
                save(left)
            known = left
    except review.ReviewError as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, str(exc))
    except (OSError, AttributeError) as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"The Windows accounts could not be read ({exc})")
    notes = [*first, f"Accounts that are switched on: {_names(found, 'user')}", f"Administrators: {_names(found, 'admin')}", f"Remote Desktop: {_names(found, 'remote')}"]
    notes += [f"accepted: {v.get('name')} ({TEXT[k.split('|')[0]].lower()}): {v['reason']}" for k, v in known.items() if v.get("reason") not in (None, "there at the first look") and k.split("|")[0] in TEXT]
    new = _new(found, known)
    if not new:
        return CheckResult(CHECK_ID, "PASS", severity, f"No new account and no new administrator ({len([k for k in found if k.startswith('user|')])} account(s) switched on)", notes)
    _open["new"] = len(new)
    admin = [n for k, n in new if k.startswith("admin|")]
    lines = [f"[{'!' if k.startswith('admin|') else '~'}] {TEXT[k.split('|')[0]]}: {n}" for k, n in new]
    return CheckResult(CHECK_ID, "FAIL" if admin else "WARN", severity, f"New administrator: {', '.join(admin)}" if admin else f"{len(new)} new way(s) to sign in to this PC", lines + notes,
                       remediation="If you or a program of yours added it, press Check and accept. If not: disconnect this PC from the network, look at Settings, Accounts, Other users (or run lusrmgr.msc), "
                                   "take the account out, change your Windows password, and find out what made it.")


# ---- the button on the card

def review_label() -> str:
    return "Check and accept..." if _open["new"] else ""


def review_items(config: dict) -> list:
    known = load() or {}
    try:
        found = look()
    except (OSError, AttributeError) as exc:
        raise review.ReviewError(f"The Windows accounts could not be read ({exc}).") from exc
    what = {"user": "somebody can sign in to this PC with this account.", "admin": "this account can change everything on this PC, also Shield.", "remote": "this account can sign in from another PC."}
    return [review.Item(k, f"{TEXT[k.split('|')[0]]}: {n}", (("Name", n), ("Number", k.split("|")[1])), "What it means: " + what[k.split("|")[0]],
                        "it is not reported any more. When it is taken out and comes back, Shield reports it again.") for k, n in _new(found, known)]


def review_accept(config: dict, item, reason: str) -> bool:
    reason = " ".join((reason or "").split())
    if not reason:
        raise review.ReviewError("Type a reason first: a few words are enough.")
    known = load()
    if known is None or item.key in known:                                  # without a list the next scan makes one, and nothing is new
        return False
    try:
        save({**known, item.key: {"name": item.facts[0][1], "reason": reason[:300], "date": date.today().isoformat()}})
    except OSError as exc:
        raise review.ReviewError(f"The list of accounts could not be written ({type(exc).__name__}).") from exc
    return True
