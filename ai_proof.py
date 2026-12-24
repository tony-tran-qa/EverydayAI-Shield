"""Can Shield show by itself that a finding of the sanity check is harmless? Then it does not ask the owner.

Only evidence counts, never who ran the command: an AI tool that was misled runs as the owner too, and it can write any comment or approval number
into a command. So each proof looks at something the command did not write itself:

    S09  a settings file of an AI tool was written       none of the files it names was changed since then: it was only read
    S01  an extension was switched on or off             its risk is accepted by the owner and the date has not passed
    S19  a second download tool after the first          the first tool was not started: its name was only text
    S02  Windows PowerShell wrote no log for a while     no Windows PowerShell was started in that time, so there was nothing to write

No proof, or any doubt (a path that cannot be read from the command, a missing record, lost log entries): the finding stays. Severity high always stays.
Nothing is remembered: every scan looks again. Read-only; of the settings files only the times are read.
"""
from __future__ import annotations

import json
import os
import re
from datetime import date, datetime, timedelta
from pathlib import Path

import accepted_risks

EXPOSURE = "mcp_injection_exposure"
SETTINGS_FILE = re.compile(r"claude_desktop_config\.json|(?<![\w-])\.?mcp\.json|\.claude\.json|\.gemini[\\/]settings\.json|\.codex[\\/]config\.toml|cline_mcp_settings\.json", re.I)
EDGE = "\"'\r\n\t<>|;,(){}[]=`"                      # a path in a command ends at one of these; a space ends it too when it is not in quotes
ASSIGNED = re.compile(r"\$(\w+)\s*=\s*([\"'])([^\"'\r\n]*)\2")
VARIABLE = re.compile(r"\$env:(\w+)|%(\w+)%|\$(\w+)", re.I)
ABSOLUTE = re.compile(r"(?:[A-Za-z]:[\\/]|\\\\\w|/)[^*?]*")
FLIP = re.compile(r"Status: (Enabled|Disabled)")
FIRST_TOOL = "certutil.exe"
COPIES = re.compile(r"copy|\bcp\b|move|\bmv\b|\bmi\b|\bci\b|\bcpi\b|\bren|rni\b|mklink|link|shutil|replace\(", re.I)          # then no proof is given
SLACK = timedelta(seconds=10)
RULES = ("S01", "S02", "S09", "S19")


# ---- reading

def last_change(path) -> float | None:
    """The newest of every time that Windows keeps for a file's content, name and attributes; None when it cannot be read or the file is not there.
    The time of the last write alone can be set back by any program."""
    try:
        info = os.stat(path)
        times = [info.st_mtime, info.st_ctime]
        if os.name == "nt":
            times.append(_change_time(path))
        return max(times)
    except (OSError, ValueError, AttributeError):
        return None


def _change_time(path) -> float:
    import ctypes
    from ctypes import wintypes

    class Basic(ctypes.Structure):
        _fields_ = [("creation", ctypes.c_int64), ("access", ctypes.c_int64), ("write", ctypes.c_int64), ("change", ctypes.c_int64), ("attributes", wintypes.DWORD)]
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = k.CreateFileW(str(path), 0x80, 7, None, 3, 0x02000000, None)          # attributes only, everything shared, existing
    if handle in (None, ctypes.c_void_p(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        info = Basic()
        if not k.GetFileInformationByHandleEx(handle, 0, ctypes.byref(info), ctypes.sizeof(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        return info.change / 10_000_000 - 11_644_473_600                          # 100 ns since 1601 -> seconds since 1970
    finally:
        k.CloseHandle(handle)


def program_starts(folder, names) -> list:
    """[(time, program)] from the process rows of these day files, oldest first."""
    out = []
    for name in names:
        try:
            with open(Path(folder) / name, encoding="utf-8-sig") as fh:
                for raw in fh:
                    if '"proc"' not in raw:                                       # most rows are not; reading them all would take long
                        continue
                    try:
                        row = json.loads(raw)
                        if row.get("source") == "proc":
                            out.append((datetime.fromisoformat(row["ts"]), str(row.get("tool_type", "")).lower()))
                    except (ValueError, KeyError, TypeError, AttributeError):
                        continue
        except OSError:
            continue
    return sorted(x for x in out if x[0].tzinfo)


def recorder(folder) -> dict:
    """What the Handler says about its process rows: {"names": {...}, "since": time, "lost": time or None}; {} when it does not say."""
    try:
        said = json.loads((Path(folder) / "state.json").read_text(encoding="utf-8"))["proc"]
        return {"names": {n.lower() + ".exe" for n in str(said["processes"]).split("|")}, "since": datetime.fromisoformat(said["processes_since"]),
                "lost": datetime.fromisoformat(said["lost_at"]) if said.get("lost_at") else None}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


# ---- the files that a command names

def named_files(command: str, env: dict) -> list | None:
    """The full path of every AI settings file in the command. None when one of them cannot be told for sure."""
    env, command = {k.upper(): v for k, v in env.items()}, re.sub(r"\$\{((?:env:)?\w+)\}", r"$\1", command)
    given: dict = {}
    for name, _quote, value in ASSIGNED.findall(command):
        given.setdefault(name.lower(), []).append(value)
    assigned = {m.lower() for m in re.findall(r"\$(\w+)\s*[-+*/]?=(?!=)", command)}

    def fill(text, depth=0):
        def one(m):
            outside, own = m[1] or m[2], (m[3] or "").lower()
            if outside:
                return env.get(outside.upper(), "\0")
            if own == "home" and own not in assigned:
                return env.get("USERPROFILE", "\0")
            values = given.get(own, [])
            if len(values) != 1 or depth > 4 or len(re.findall(rf"\${own}\s*[-+*/]?=(?!=)", command, re.I)) != 1:         # set twice, or not from plain text
                return "\0"
            return fill(values[0], depth + 1)
        text = VARIABLE.sub(one, text)
        return env.get("USERPROFILE", "\0") + text[1:] if re.match(r"~[\\/]", text) else text

    out = []
    for m in SETTINGS_FILE.finditer(command):
        start = m.start()
        while start and command[start - 1] not in EDGE:
            start -= 1
        whole = command[start:m.end()].strip()
        if re.match(r"[\w.-]", command[m.end():m.end() + 1]):
            return None                                                            # another file, for example mcp.json.bak
        for text in (whole, whole.rsplit(" ", 1)[-1]):
            path = fill(text)
            if "\0" not in path and "$" not in path and "%" not in path and ABSOLUTE.fullmatch(path):
                out.append(path)
                break
        else:
            return None
    return sorted(set(out)) or None


# ---- the proofs

class Prover:
    def __init__(self, folder, day_files, config: dict, rows, env=None, today: date | None = None, changed=last_change):
        """`rows`: {(file, line): the stored row} for the rows that the findings point at."""
        self.folder, self.day_files, self.config, self.rows = folder, day_files, config, rows
        self.env, self.today, self.changed = dict(os.environ if env is None else env), today or date.today(), changed
        self._starts = None

    def starts(self) -> list:
        if self._starts is None:
            self._starts = program_starts(self.folder, self.day_files)
        return self._starts

    def __call__(self, finding) -> str:
        """The proof in one sentence, or "" when there is none."""
        look = {"S01": self._flip, "S02": self._silence, "S09": self._written, "S19": self._second_tool}.get(finding.signature_id)
        if look is None or finding.severity == "high" or not finding.refs:
            return ""
        rows = [self.rows.get((r.get("file"), r.get("line"))) for r in finding.refs]
        try:                                                                     # a row that could not be found (None) ends below as well
            return look(rows, [datetime.fromisoformat(r["ts"]) for r in rows])
        except (KeyError, ValueError, TypeError):
            return ""

    def _written(self, rows, times) -> str:
        if rows[0].get("truncated"):
            return ""
        files = named_files(str(rows[0]["command"]), self.env)
        for path in files or [""]:
            at = self.changed(path) if path else None
            if at is None or at >= (times[0] - SLACK).timestamp():
                return ""
        return "it only read " + " and ".join(sorted({Path(f.replace("\\", "/")).name for f in files})) + ": the file was not changed since"

    def _flip(self, rows, times) -> str:
        row = rows[0]
        source, _, rest = str(row["record_id"]).partition(":")
        ident = rest.removesuffix(":" + row["ts"])
        if source != "mcpstate" or not FLIP.fullmatch(str(row["command"])):
            return ""
        accepted, _notes = accepted_risks.load((self.config.get("checks", {}).get(EXPOSURE) or {}).get("accepted_risks_file"), EXPOSURE)
        until = [day for text, day in accepted.items() if text.startswith(f"Claude Desktop extension '{ident}' is ENABLED") and day >= max(self.today, times[0].date())]
        return f"you accepted {ident.rsplit('.', 1)[-1]} until {max(until).isoformat()}, so switching it on or off is expected" if until else ""

    def _second_tool(self, rows, times) -> str:
        said = recorder(self.folder)
        begin, end = times[0] - SLACK, times[-1] + SLACK
        if not said or FIRST_TOOL not in said["names"] or said["since"] > begin or (said["lost"] and said["lost"] >= begin) or any(COPIES.search(str(r["command"])) for r in rows):
            return ""
        starts = self.starts()
        if not any(t < begin for t, _n in starts) or not any(t > end for t, _n in starts) or any(begin <= t <= end and n == FIRST_TOOL for t, n in starts):
            return ""
        return f"{FIRST_TOOL} was not started at that time, its name was only text"

    def _silence(self, rows, times) -> str:
        if rows[0]["source"] != "ps5" or len(times) != 2:
            return ""
        said = recorder(self.folder)
        if "powershell.exe" not in said.get("names", ()) or (said["lost"] and said["lost"] >= times[0]):
            return ""
        between = [n for t, n in self.starts() if times[0] < t < times[1]]
        return "no Windows PowerShell was started in that time, so it had nothing to write" if between and "powershell.exe" not in between else ""
