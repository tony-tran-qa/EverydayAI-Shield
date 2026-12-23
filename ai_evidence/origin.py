"""Who started a record that names no actor? Worked out from process numbers and the parent program the log already holds.

1. The process, or the process that started it, belongs to an AI tool's command: it is counted as started by that tool.
2. The parent is a program with a known name (PROGRAMS, or a name the owner taught): it is counted under that name.
3. Otherwise it stays unexplained, under the parent's file name, so the biggest group is easy to see and to name next.
"""
from __future__ import annotations

import json
import os
import re
from datetime import date, timedelta
from pathlib import Path

AI, PROGRAM, UNEXPLAINED = "started by AI", "program", "unexplained"
WINDOW = timedelta(minutes=30)          # Windows uses process numbers again, so an old match means nothing
STARTS = ("proc", "sysmon")             # these sources record a program start; the others record text run inside a program
PROGRAMS = (("everydayai-shield.py", "EverydayAI-Shield itself"), ("everydayai-shield_service.py", "EverydayAI-Shield itself"),
            ("everydayai-handler.py", "EverydayAI-Handler"))
_PARENT = re.compile(r"^(\S.*?) \(pid (\d+)\)")


def parent_of(text: str) -> tuple:
    """'pythonw.exe (pid 42) <command line>' -> ('pythonw.exe', 42); ('', None) when the log does not say."""
    m = _PARENT.match(text)
    return (m[1].lower(), int(m[2])) if m else ("", None)


class Tracer:
    """Give it the rows in time order. It remembers which running processes belong to an AI tool."""

    def __init__(self, names=None):
        self._names = {k.lower(): v for k, v in (names or {}).items()}
        self._ai: dict = {}                              # process number -> last time an AI tool was seen in it

    def _recent(self, pid, when) -> bool:
        seen = self._ai.get(pid)
        return seen is not None and when - seen <= WINDOW

    def see(self, row, is_ai: bool) -> tuple:
        """-> (kind, label). An AI row gives ('', '')."""
        exe, parent_pid = parent_of(row.parent)
        starts = row.source in STARTS
        by_ai = is_ai or self._recent(parent_pid, row.ts) or (not starts and self._recent(row.pid, row.ts))
        if row.pid is not None:
            if by_ai:
                self._ai[row.pid] = row.ts
            elif starts:
                self._ai.pop(row.pid, None)              # the number now belongs to another program
        if is_ai:
            return "", ""
        if by_ai:
            return AI, ""
        known = next((label for part, label in PROGRAMS if part in row.parent.lower()), "") or self._names.get(exe, "")
        return (PROGRAM, known) if known else (UNEXPLAINED, exe or "not stated")


# ---- names the owner taught

def read_names(path) -> dict:
    """{program file name: name}. {} when nothing was taught. Raises ValueError when the file is there and cannot be used."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict) or not all(isinstance(v, dict) and isinstance(v.get("name"), str) for v in data.values()):
        raise ValueError("not a list of names")
    return {k: f"{v['name']} (named by the owner)" for k, v in data.items()}


def teach(path, program: str, name: str, today: date):
    program, name = program.strip().lower(), name.strip()
    if not program or not name:
        raise ValueError("give both, for example --name code.exe=\"VS Code\"")
    path = Path(path)
    read_names(path)                                     # a damaged file is not overwritten
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    data[program] = {"name": name, "since": today.isoformat()}
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
