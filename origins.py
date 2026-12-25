"""Where does a program come from? For a program that no publisher vouches for: who it says made it, what put it on this PC and when, whether you ever opened it, and its fingerprint.

Shield asks what a person would look up: the file itself, Windows' list of installed updates, the list of installed programs, and the list of programs that were opened by hand.
All of it is on this PC. Nothing is sent, and nothing is changed. These are facts to decide with and no verdict: a name and a time can be made up, so no card gets better because of them.

A new source is one function in SOURCES: it gets the Program and gives lines of text.
"""
from __future__ import annotations

import codecs
import hashlib
import ntpath
import os
import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import publishers
import windows_answer
from process_utils import run_hidden

SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$files = @($env:SHIELD_PATHS -split "`n" | Where-Object { $_ } | ForEach-Object { $v = (Get-Item -LiteralPath $_).VersionInfo; @{ path = $_; company = "$($v.CompanyName)"; product = "$($v.ProductName)"; version = "$($v.ProductVersion)" } })
$updates = $null
try { $s = (New-Object -ComObject Microsoft.Update.Session -ErrorAction Stop).CreateUpdateSearcher(); $n = $s.GetTotalHistoryCount()
  $updates = @(if ($n) { $s.QueryHistory(0, $n) | Where-Object { $_.ResultCode -in 2, 3 -and $_.Operation -eq 1 } | ForEach-Object { @{ at = $_.Date.ToString('s'); title = "$($_.Title)" } } }) } catch { }
@{ files = $files; updates = $updates } | ConvertTo-Json -Depth 4 -Compress
"""
SAME_TIME = timedelta(minutes=10)                          # an update is written down when it is ready, a little after its files
MAX_HASH, MAX_PROGRAMS = 512 * 1024 * 1024, 20
KINDS = (("hidclass", "a mouse, a keyboard or their receiver"), ("mouse", "a mouse"), ("keyboard", "a keyboard"), ("bluetooth", "a Bluetooth device"), ("printer", "a printer"), ("image", "a camera or scanner"),
         ("camera", "a camera"), ("media", "a sound device"), ("audio", "a sound device"), ("display", "a graphics card or screen"), ("usb", "a USB device"), ("net", "a network device"))
FOLDERS = {"{6D809377-6AF0-444B-8957-A3773F02200E}": "ProgramFiles", "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "ProgramFiles(x86)", "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "SystemRoot"}      # as Windows writes them in its list
UNSIGNED = {"NotSigned": "it has no signature, so nobody confirms that", "HashMismatch": "the file was changed after it was signed. Do not trust it"}


@dataclass
class Program:
    path: str
    made: tuple = ()                                       # when its folder and the file were made here
    company: str = ""
    product: str = ""
    version: str = ""
    signature: str = ""
    sha256: str = ""
    updates: list | None = None                            # [(time, title)], None when Windows does not say
    installed: list = field(default_factory=list)          # [{name, version, publisher, date, folder}]
    opened: tuple | None = None                            # (how often, last time or None); None when Windows has no such list

    @property
    def maker(self) -> str:
        """The first word of the company, as it stands in the title of an update: 'Logitech, Inc.' -> 'logitech'."""
        word = re.match(r"\w+", self.company)
        return word[0].lower() if word and len(word[0]) > 2 and word[0].lower() != "the" else ""


# ---- what is said about it

def _day(when: datetime) -> str:
    return when.strftime("%Y-%m-%d %H:%M")


def who(p: Program) -> list:
    name = " ".join(x for x in (p.product, p.version) if x)
    says = f"it says {p.company or 'nothing'}" + (f" ({name})" if name else "")
    return [f"Who made it: {says}, but {UNSIGNED.get(p.signature, 'its signature could not be confirmed')}"]


def how(p: Program) -> list:
    """What put it here. Windows Update is named only when both the time and the maker fit."""
    if p.updates is None:
        out = ["How it came here: Windows did not say what it installed"]
    else:
        near = [(t, title) for t, title in p.updates if any(abs(t - m) <= SAME_TIME for m in p.made)]
        fits = [x for x in near if p.maker and re.search(rf"\b{re.escape(p.maker)}\b", x[1], re.I)]
        if fits:
            when, title = min(fits, key=lambda x: min(abs(x[0] - m) for m in p.made))
            out = [f"How it came here: with Windows Update on {_day(when)} ({title}). It was probably not installed by hand"]
        else:
            out = [f"How it came here: not with Windows Update. It was put here on {_day(min(p.made))}" if p.made else "How it came here: not known"]
    mine = next((i for i in p.installed if _inside(p.path, i["folder"])), None)
    if mine:
        out.append(f"It belongs to the installed program {mine['name']}" + (f" {mine['version']}" if mine["version"] else "") + (f" of {mine['publisher']}" if mine["publisher"] else "") + ". It can be removed in Settings, Apps, Installed apps")
    return out


def why(p: Program) -> list:
    """A driver of the same maker says that a device of that maker was here."""
    if not p.maker:
        return []
    for when, title in sorted(p.updates or []):
        kind = next((text for word, text in KINDS if re.search(rf"\b{word}\b", title, re.I)), "")
        if kind and re.search(rf"\b{re.escape(p.maker)}\b", title, re.I):
            return [f"Why: Windows Update installed a driver of this maker for {kind} on {_day(when)}. Such a device was probably connected then"]
    return []


def used(p: Program) -> list:
    if p.opened is None:
        return []
    count, last = p.opened
    return [f"Opened by you: {count} time(s)" + (f", last on {_day(last)}" if last else "") if count else "Opened by you: Windows has no note of it"]


def where(p: Program, env=None) -> list:
    env = os.environ if env is None else env
    safe = any(_inside(p.path, env.get(name, "")) for name in ("ProgramFiles", "ProgramFiles(x86)", "SystemRoot"))
    return [] if safe else ["Where: in a folder that every program of yours can write to, without administrator rights"]


def known(p: Program) -> list:
    return [f"Is it a known file: look for its fingerprint on virustotal.com. Shield sends nothing. SHA-256 {p.sha256}"] if p.sha256 else []


SOURCES = (who, how, why, used, where, known)


# ---- asking Windows

def _norm(path: str) -> str:
    return ntpath.normcase(ntpath.normpath(path)) if path else ""


def _inside(path: str, folder: str) -> bool:
    here = _norm(folder)
    return len(ntpath.splitdrive(here)[1]) > 1 and _norm(path).startswith(here.rstrip("\\") + "\\")


def _born(path: str) -> list:
    """When the file and its folder were made on this PC."""
    out = []
    for one in (path, os.path.dirname(path)):
        st = os.stat(one)
        out.append(datetime.fromtimestamp(getattr(st, "st_birthtime", st.st_ctime), timezone.utc).astimezone())
    return out


def _fingerprint(path: str) -> str:
    try:
        if os.path.getsize(path) > MAX_HASH:
            return ""
        with open(path, "rb") as fh:
            return hashlib.file_digest(fh, "sha256").hexdigest()
    except OSError:
        return ""


def ask_windows(paths: list, timeout: float = 30) -> dict:
    """{"files": [...], "updates": [...] or None}: one hidden PowerShell call for all. The text of the script is fixed, the paths travel beside it."""
    env = {**{k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}, "SHIELD_PATHS": "\n".join(p for p in paths if "\n" not in p)}
    try:
        done = run_hidden(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", SCRIPT], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, env=env)
        return windows_answer.parse(done.stdout) or {}
    except Exception:
        return {}


def update_list(rows) -> list | None:
    """[(local time, title)] of what Windows Update installed. It writes its times in UTC."""
    if not isinstance(rows, list):
        return None
    out = []
    for r in rows:
        try:
            out.append((datetime.fromisoformat(r["at"]).replace(tzinfo=timezone.utc).astimezone(), str(r["title"])[:200]))
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            continue
    return out


def installed_programs() -> list:
    """The list behind Settings, Apps, with the folder of each when it can be told."""
    try:
        import winreg
    except ImportError:
        return []
    out, place = [], r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
    for hive, view in ((winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY), (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY), (winreg.HKEY_CURRENT_USER, 0)):
        try:
            with winreg.OpenKey(hive, place, 0, winreg.KEY_READ | view) as top:
                for n in range(winreg.QueryInfoKey(top)[0]):
                    try:
                        with winreg.OpenKey(top, winreg.EnumKey(top, n)) as key:
                            out.append(_installed(lambda name, key=key: winreg.QueryValueEx(key, name)[0]))
                    except OSError:                        # one that cannot be read does not hide the others
                        continue
        except OSError:
            continue
    return [x for x in out if x]


def _installed(read) -> dict | None:
    def text(name):
        try:
            return str(read(name) or "").strip()
        except OSError:
            return ""
    name, folder = text("DisplayName"), text("InstallLocation").strip('"')
    if not folder:                                         # else the folder of its uninstaller or of its picture
        for one in (text("UninstallString"), text("DisplayIcon")):
            found = re.match(r'"?([A-Za-z]:\\[^"]+?\.(?:exe|ico))', one, re.I)
            if found and not re.search(r"\\(windows|package cache)\\", found[1], re.I):
                folder = ntpath.dirname(found[1])
                break
    return {"name": name, "version": text("DisplayVersion"), "publisher": text("Publisher"), "folder": folder} if name and folder else None


def opened_list(env=None) -> dict | None:
    """{path: (how often, last time)} of the programs that were opened by hand, as Windows counts them for the Start menu. None when it keeps no such list."""
    try:
        import winreg
    except ImportError:
        return None
    rows, place = [], r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, place) as top:
            for n in range(winreg.QueryInfoKey(top)[0]):
                try:
                    with winreg.OpenKey(top, winreg.EnumKey(top, n) + r"\Count") as key:
                        rows += [winreg.EnumValue(key, i)[:2] for i in range(winreg.QueryInfoKey(key)[1])]
                except OSError:
                    continue
    except OSError:
        return None
    return read_opened(rows, os.environ if env is None else env) if rows else None


def read_opened(rows, env) -> dict:
    out = {}
    for name, data in rows:
        path = codecs.decode(str(name), "rot13")            # Windows' own way to write it
        folder = FOLDERS.get(path[:38].upper())
        path = env.get(folder, "") + path[38:] if folder else path
        if not isinstance(data, bytes) or len(data) < 68 or not ntpath.isabs(path):
            continue
        count, ticks = struct.unpack_from("<i", data, 4)[0], struct.unpack_from("<q", data, 60)[0]
        try:
            last = datetime.fromtimestamp(ticks / 1e7 - 11644473600, timezone.utc).astimezone() if ticks > 0 else None
        except (OverflowError, OSError, ValueError):
            last = None
        out[_norm(path)] = (count, last)
    return out


# ---- all together

class Origins:
    """Remembers what it found until the file changes, so a scan does not ask again."""

    def __init__(self, ask=ask_windows, installed=installed_programs, opened=opened_list, signatures=publishers.signatures):
        self._ask, self._installed, self._opened, self._signatures, self._kept = ask, installed, opened, signatures, {}

    def lines(self, paths) -> dict:
        """{path: [what is known about it]}. Never raises: a source that gives no answer is left out or says so."""
        out, new = {}, {}
        for path in list(dict.fromkeys(p for p in paths if p and ntpath.isabs(p)))[:MAX_PROGRAMS]:
            try:
                st = os.stat(path)
            except (OSError, ValueError):
                out[path] = ["The program is not there any more: only its entry was left behind"]
                continue
            state = (st.st_size, st.st_mtime_ns)
            if path in self._kept and self._kept[path][0] == state:
                out[path] = self._kept[path][1]
            else:
                new[path] = state
        if new:
            out.update(self._look(new))
        return out

    def _look(self, new: dict) -> dict:
        said = self._ask(list(new))
        updates, about = update_list(said.get("updates")), {f["path"]: f for f in said.get("files") or [] if isinstance(f, dict) and "path" in f}
        installed, opened, signed, out = self._installed(), self._opened(), self._signatures(list(new)), {}
        for path, state in new.items():
            f = about.get(path, {})
            try:
                made = tuple(_born(path))
            except OSError:
                made = ()
            p = Program(path, made, *(re.sub(r"\s+", " ", str(f.get(k) or "")).strip()[:80] for k in ("company", "product", "version")), signature=signed.get(path, ("", ""))[0], sha256=_fingerprint(path),
                        updates=updates, installed=installed, opened=None if opened is None else opened.get(_norm(path), (0, None)))
            out[path] = [line for source in SOURCES for line in source(p)]
            if updates is not None and path in about:       # half an answer is asked for again
                self._kept[path] = (state, out[path])
        return out


SHARED = Origins()


def under(paths) -> dict:
    """The same, as lines that stand under a line of a card."""
    return {path: [f"      {line}" for line in lines] for path, lines in SHARED.lines(paths).items()}
