"""What a scheduled task starts: its command, as whom, and the SHA-256 of every script behind it. Read-only.

A name and a folder say little about a task: the script in that folder can be changed any time. So this reads the task's own definition from Windows and follows it: a task that starts a
.vbs that starts a .ps1 gives both files. Not followed: what a script puts together while it runs, modules it loads by name, and data files.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from own_signature.book import digest
from process_utils import run_hidden

SCRIPTS = (".ps1", ".psm1", ".vbs", ".js", ".wsf", ".hta", ".bat", ".cmd", ".py", ".pyw")
PROGRAMS = (".exe", ".com", ".dll", ".jar")
_ENDS = "|".join(e[1:] for e in SCRIPTS + PROGRAMS)
_PATH = re.compile(rf"(?:[A-Za-z]:|\\\\[^\\/\"'<>|*?\s:]+)[\\/][^\"'<>|*?\r\n:]*?\.(?:{_ENDS})(?![\w.])", re.I)
_BARE = re.compile(rf"(?<![\w\\/:.-])[\w.\\/-]+?\.(?:{'|'.join(e[1:] for e in SCRIPTS)})(?![\w.])", re.I)
_ANY = re.compile(r"[A-Za-z]:[\\/][^\"'<>|*?\r\n:]*")
_AS_KIND = re.compile(r"(?:^|\s)//e:", re.I)              # tells the script host to run a file as a script, whatever its name is
_NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
MAX_FILES, MAX_READ, MAX_HASH = 40, 2 * 1024 * 1024, 64 * 1024 * 1024
MISSING = digest(b"there is no such file")


@dataclass(frozen=True)
class Task:
    name: str
    runs: tuple = ()                                      # what it starts, as it stands in the task
    things: dict = field(default_factory=dict)            # {name: SHA-256} of the task itself and of every file behind it: this is what gets signed
    files: tuple = ()                                     # ((path, when it was changed last or ""), ...)
    problem: str = ""                                     # why it cannot be told; then nothing of it can be signed


def look(name: str, ask=None) -> Task:
    try:
        xml = (ask or _ask)(name)
        root = ET.fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", xml))
    except (OSError, ValueError, ET.ParseError, subprocess.SubprocessError):
        return Task(name, problem="Windows did not say what it starts")
    actions = [a for part in root.iter(_NS + "Actions") for a in part]
    if not actions or any(a.tag != _NS + "Exec" for a in actions):
        return Task(name, problem="it does not start a program or script, so there is no file to look at")
    said = [{e.tag.replace(_NS, ""): (e.text or "").strip() for e in a} for a in actions]
    runs = tuple(" ".join(x for x in (a.get("Command", ""), a.get("Arguments", "")) if x) for a in said)
    try:
        files = _follow(said)
    except _Unclear as exc:
        return Task(name, runs, problem=str(exc))
    who = sorted((e.tag.replace(_NS, ""), (e.text or "").strip()) for part in root.iter(_NS + "Principal") for e in part)
    things = {name: digest(json.dumps([said, who], sort_keys=True, ensure_ascii=False).encode("utf-8")), **{f"{name} > {path}": sha for path, (sha, _w) in files.items()}}
    return Task(name, runs, things, tuple((path, when) for path, (_s, when) in files.items()))


def changed(task: Task, signed: dict) -> list:
    """What is not as it was signed; [] when all of it is. `signed`: {name: SHA-256} from the book of signatures."""
    out = [f"{os.path.basename(path)}" + (f" (changed {when})" if when else " (gone)") for path, when in task.files if signed.get(f"{task.name} > {path}") != task.things[f"{task.name} > {path}"]]
    return out or ([] if signed.get(task.name) == task.things.get(task.name) else ["the task itself: what it starts, or as whom"])


class _Unclear(Exception):
    pass


def _ask(name: str) -> str:
    out = run_hidden(["schtasks", "/query", "/tn", name, "/xml"], capture_output=True, timeout=15)
    if out.returncode:
        raise OSError("no such task")
    return out.stdout.decode("utf-16" if out.stdout[:2] in (b"\xff\xfe", b"\xfe\xff") else "oem" if os.name == "nt" else "utf-8", "replace")


def _follow(actions) -> dict:
    """{path in small letters: (SHA-256, when it was changed last)} of every file that is started, and of the ones that these name."""
    todo, out = [], {}
    for a in actions:
        text, home = _plain(a.get("Command", "") + "\n" + a.get("Arguments", "")), _plain(a.get("WorkingDirectory", ""))
        named = _paths(text)
        if _AS_KIND.search(text) or (not any(_end(p) in SCRIPTS for p in named) and any(_is_file(p.strip()) for p in _ANY.findall(text) if _end(p.strip()) not in SCRIPTS + PROGRAMS)):
            raise _Unclear("it uses a file whose name does not say that it is a script")
        if any(" " in p and not _is_file(p) for p in named):
            raise _Unclear("it is not clear where the name of a file in it ends")
        todo += named
        for bare in _BARE.findall(_PATH.sub(" ", text)):
            if not home:
                raise _Unclear(f"it starts {bare} without saying in which folder")
            todo.append(os.path.join(home, bare))
    while todo:
        path = os.path.normpath(todo.pop(0))
        key, end = path.lower(), _end(path)
        if key in out or (end in PROGRAMS and _installed(key)):
            continue
        if path.startswith("\\\\"):
            raise _Unclear(f"{os.path.basename(path)} is on another computer")
        if len(out) >= MAX_FILES:
            raise _Unclear(f"more than {MAX_FILES} files are behind it")
        try:
            with open(path, "rb") as fh:
                data = fh.read(MAX_HASH + 1)
            when = datetime.fromtimestamp(os.stat(path).st_mtime).strftime("%Y-%m-%d %H:%M")
        except FileNotFoundError:
            out[key] = (MISSING, "")
            continue
        except OSError as exc:
            raise _Unclear(f"{os.path.basename(path)} could not be read") from exc
        if len(data) > (MAX_READ if end in SCRIPTS else MAX_HASH):
            raise _Unclear(f"{os.path.basename(path)} is too big to look at")
        out[key] = (digest(data), when)
        if end in SCRIPTS:
            todo += _paths(_plain(_text(data), os.path.dirname(path)))
    return out


def _end(path: str) -> str:
    return os.path.splitext(path)[1].lower()


def _is_file(path: str) -> bool:
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except (OSError, ValueError):
        return False


def _paths(text: str) -> list:
    return _PATH.findall(text)


def _installed(key: str) -> bool:
    """Windows' own programs and installed ones: an update changes them, and other checks look at them."""
    return any(key.startswith(home.lower().rstrip("\\") + "\\") for name in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)") if (home := os.environ.get(name)))


def _text(data: bytes) -> str:
    return data.decode("utf-16", "replace") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else data.decode("utf-8", "replace")


def _plain(text: str, here: str = "") -> str:
    """With the variables filled in that say where a file is."""
    if here:
        text = re.sub(r"\$\{?PSScriptRoot\}?[\\/]?|%~dp0\\?", lambda _m: here + "\\", text, flags=re.I)
    text = re.sub(r"\$\{?env:(\w+)\}?", r"%\1%", text, flags=re.I)
    return re.sub(r"%([\w()]+)%", lambda m: os.environ.get(m[1]) or m[0], text)
