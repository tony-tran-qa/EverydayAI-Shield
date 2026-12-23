"""Responders: what happens after a verdict. Alert only is the default. Quarantine is opt-in and is the only one that changes a file.

A Responder has `respond(verdict) -> list[str]` (what it did, one line each; the pipeline keeps them on the stored record).

AlertOnly changes nothing on the PC: the alert is the check result and the stored record.

Quarantine (Phase 5) MOVES a flagged file out of the watched folder into a Shield-owned folder. It never deletes anything, never
overwrites anything, never touches a file outside the watched folders, never touches a file that changed since it was looked at, and
renames the moved file with a `.quarantine` ending so it cannot be started by a double click. Next to the file it writes a small JSON
note (where it came from, hash, why it was flagged) and the result line carries a plain PowerShell command that puts the file back,
so restoring needs no Shield at all. It is off unless `quarantine` is switched on in config.local.json.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Protocol

from .model import file_name, rank

_log = logging.getLogger("download_guard.quarantine")
SUFFIX = ".quarantine"
NOTE_SUFFIX = ".json"
_UNSAFE = re.compile(r'[^\w.\- ]+')


class Responder(Protocol):
    def respond(self, verdict) -> list: ...


class AlertOnly:
    def respond(self, verdict) -> list:
        return []


def _ps_quote(text: str) -> str:
    """A PowerShell single-quoted string (a quote inside is doubled), so a file name with an apostrophe cannot break out of the command."""
    return "'" + str(text).replace("'", "''") + "'"


def restore_command(quarantined: str, original: str) -> str:
    return f"Move-Item -LiteralPath {_ps_quote(quarantined)} -Destination {_ps_quote(original)}"


def _norm(path: str) -> str:
    """The real location: links and folder junctions are followed, so a junction placed inside a watched folder cannot make Shield move a
    file that lives somewhere else (a known way to abuse an antivirus quarantine)."""
    return os.path.normcase(os.path.realpath(str(path)))


def inside(path: str, folder: str) -> bool:
    """True when `path` is below `folder` (case-insensitive on Windows; `..`, links and junctions resolved; a sibling with the same start is not inside)."""
    p, f = _norm(path), _norm(folder).rstrip("\\/")
    return p.startswith(f + os.sep)


def safe_name(name: str, limit: int = 100) -> str:
    cleaned = _UNSAFE.sub("_", file_name(name)).strip(" .") or "file"
    return cleaned[:limit]


def replace_or_move(src: str, dst: str) -> None:
    """A rename when both are on the same drive (atomic); otherwise copy then remove the source, as shutil.move does. Never overwrites."""
    if os.path.lexists(dst):
        raise FileExistsError(dst)
    try:
        os.rename(src, dst)                 # os.rename refuses to overwrite on Windows; on POSIX the lexists check above covers it
    except OSError:
        shutil.move(src, dst)


class Quarantine:
    """See the module text. Every outside effect (move, clock, file facts) is handed in, so it is tested without touching a disk."""

    def __init__(self, folder, roots, min_severity="HIGH", max_per_hour=20, mover=replace_or_move, clock=datetime.now,
                 stat=os.stat, isfile=os.path.isfile, islink=os.path.islink, mkdir=None, write_note=None):
        self.folder = str(folder)
        self.roots = [str(r) for r in roots if r]
        self.min_rank = rank(min_severity) if min_severity in ("LOW", "MEDIUM", "HIGH") else rank("HIGH")
        self.max_per_hour = int(max_per_hour)
        self._mover, self._clock, self._stat, self._isfile, self._islink = mover, clock, stat, isfile, islink
        self._mkdir = mkdir or (lambda p: Path(p).mkdir(parents=True, exist_ok=True))
        self._write_note = write_note or self._default_note
        self._recent: deque = deque()

    @staticmethod
    def _default_note(path: str, note: dict) -> None:
        with open(path, "x", encoding="utf-8", newline="\n") as fh:
            json.dump(note, fh, ensure_ascii=False, indent=1)

    def _over_limit(self, now: datetime) -> bool:
        while self._recent and (now - self._recent[0]).total_seconds() > 3600:
            self._recent.popleft()
        return len(self._recent) >= self.max_per_hour

    def _refuse(self, event, why: str) -> list:
        line = f"quarantine skipped ({why}): {file_name(event.path)}"
        _log.warning(line)
        return [line]

    def respond(self, verdict) -> list:
        try:
            return self._respond(verdict)
        except Exception as exc:                       # never raises: a failure is a line on the record, the file stays where it is
            return [f"quarantine failed ({type(exc).__name__}): {file_name(verdict.event.path)}"]

    def _respond(self, verdict) -> list:
        event = verdict.event
        if rank(verdict.severity) < self.min_rank:
            return []
        path = event.path
        if not any(inside(path, r) for r in self.roots):         # no watched folders at all means nothing is inside one
            return self._refuse(event, "not inside a watched folder")
        if inside(path, self.folder):
            return self._refuse(event, "already in the quarantine folder")
        if self._islink(path) or not self._isfile(path):
            return self._refuse(event, "not a regular file any more")
        try:
            st = self._stat(path)
        except OSError:
            return self._refuse(event, "cannot be read")
        if st.st_size != event.size or st.st_mtime_ns != event.mtime_ns:
            return self._refuse(event, "changed after it was looked at")
        now = self._clock()
        if self._over_limit(now):
            return self._refuse(event, f"limit of {self.max_per_hour} per hour reached")
        sha = str(event.facts.get("sha256", ""))[:8] or "nohash"
        stem = f"{now:%Y%m%d-%H%M%S}_{sha}_{safe_name(path)}"
        self._mkdir(self.folder)
        dest, n = os.path.join(self.folder, stem + SUFFIX), 1
        while os.path.lexists(dest) or os.path.lexists(dest + NOTE_SUFFIX):
            n += 1
            dest = os.path.join(self.folder, f"{stem}_{n}{SUFFIX}")
        try:
            self._mover(path, dest)
        except OSError as exc:
            return self._refuse(event, f"could not be moved: {type(exc).__name__}")
        self._recent.append(now)
        lines = [f"quarantined {file_name(path)} -> {dest}"]
        note = {"original_path": path, "quarantined_to": dest, "moved_at": now.isoformat(timespec="seconds"), "size": event.size,
                "mtime_ns": event.mtime_ns, "sha256": event.facts.get("sha256", ""), "severity": verdict.severity,
                "findings": [{"rule": f.rule_id, "severity": f.severity, "title": f.title} for f in verdict.effective],
                "restore": restore_command(dest, path)}
        try:
            self._write_note(dest + NOTE_SUFFIX, note)
        except OSError as exc:
            lines.append(f"quarantine note not written ({type(exc).__name__}); the restore command below still works")
        lines.append("restore: " + restore_command(dest, path))
        _log.info("quarantined %s -> %s (severity %s, %d finding(s))", path, dest, verdict.severity, len(note["findings"]))
        return lines


def list_quarantined(folder) -> list:
    """The notes in a quarantine folder, oldest first. A missing folder or an unreadable note is skipped, never an error."""
    out = []
    try:
        names = sorted(n for n in os.listdir(folder) if n.endswith(SUFFIX + NOTE_SUFFIX))
    except OSError:
        return out
    for name in names:
        try:
            note = json.loads(Path(folder, name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(note, dict) and note.get("original_path") and note.get("quarantined_to"):
            out.append(note)
    return out


def restore(note: dict, mover=replace_or_move, isfile=os.path.lexists) -> str:
    """Put a quarantined file back. Returns a one-line result. Refuses to overwrite: if the original path is taken it says so and does nothing."""
    src, dst = note.get("quarantined_to", ""), note.get("original_path", "")
    if not src or not dst:
        return "restore refused: the note has no paths"
    if not isfile(src):
        return f"restore refused: {file_name(src)} is not in the quarantine folder any more"
    if isfile(dst):
        return f"restore refused: {dst} already exists"
    try:
        mover(src, dst)
    except OSError as exc:
        return f"restore failed ({type(exc).__name__}): {file_name(src)}"
    _log.info("restored %s -> %s", src, dst)
    return f"restored {file_name(dst)} -> {dst}"
