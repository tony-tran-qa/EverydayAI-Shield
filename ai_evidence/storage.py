"""Question 8: which AI data is stored on this PC, and how is it deleted? Only names, sizes and dates are read, never a file's content. Nothing is deleted."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from .model import NOT_SHOWN, PARTLY, SHOWN, Answer

QUESTION = "What AI data is stored here, and how is it deleted?"
MAX_FILES = 100_000                 # in one place; a bigger folder is counted up to here and the page says so
PURGE = "claude purge (one project), or delete by age: cleanupPeriodDays in its settings"
PLACES = (                           # tool, what, where, how it is deleted
    ("Claude Code", "Chats, with what the tools read and wrote", "%USERPROFILE%\\.claude\\projects", PURGE),
    ("Claude Code", "Earlier versions of files it changed", "%USERPROFILE%\\.claude\\file-history", PURGE),
    ("Claude Code", "What you typed", "%USERPROFILE%\\.claude\\history.jsonl", PURGE),
    ("Codex", "Chats", "%USERPROFILE%\\.codex\\sessions", "Delete the files"),
    ("Codex", "What you typed", "%USERPROFILE%\\.codex\\history.jsonl", "Delete the file"),
    ("Claude desktop app", "Settings, cache and local data", "%APPDATA%\\Claude", "Chats: in the app. Local data: uninstall the app"),
    ("Cursor", "Chats and settings of each project", "%APPDATA%\\Cursor\\User\\workspaceStorage", "In Cursor"),
    ("Ollama", "Models (no chats)", "%USERPROFILE%\\.ollama\\models", "ollama rm <model>"),
    ("Ollama", "What you typed in the terminal", "%USERPROFILE%\\.ollama\\history", "Delete the file"),
    ("EverydayAI", "Agent gate log and answers", "%USERPROFILE%\\EverydayAI\\gate", "Deleted by itself after 365 days"),
    ("EverydayAI", "Evidence reports", "%USERPROFILE%\\EverydayAI\\ai_evidence", "Delete the files"),
)


@dataclass
class Size:
    files: int = 0
    bytes: int = 0
    oldest: date | None = None
    newest: date | None = None
    cut: bool = False
    unread: int = 0

    def add(self, stat):
        self.files += 1
        self.bytes += stat.st_size
        day = date.fromtimestamp(stat.st_mtime)
        self.oldest, self.newest = min(self.oldest or day, day), max(self.newest or day, day)


def measure(path, limit=MAX_FILES) -> Size:
    out, todo = Size(), [str(path)]
    if os.path.isfile(path):
        out.add(os.stat(path))
        return out
    while todo:
        try:
            with os.scandir(todo.pop()) as entries:
                for e in entries:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            todo.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            if out.files >= limit:
                                out.cut = True
                                return out
                            out.add(e.stat(follow_symlinks=False))
                    except OSError:
                        out.unread += 1
        except OSError:
            out.unread += 1
    return out


def readable(size: int) -> str:
    for unit in ("bytes", "KB", "MB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "bytes" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


def project_folder(folder: str) -> str:
    """The name Claude Code gives the chats of a project: its path with every other sign as a dash."""
    return re.sub(r"[^A-Za-z0-9]", "-", folder)


class Storage:
    def __init__(self, inventory, places=PLACES, limit=MAX_FILES):
        self.inv, self.places, self.limit = inventory, places, limit

    def answer(self) -> Answer:
        rows, total, cut, unread, own = [], 0, [], 0, None
        for tool, what, template, how in self.places:
            path = Path(self.inv._expand(template))
            if not path.exists():
                continue
            size = measure(path, self.limit)
            total, unread = total + size.bytes, unread + size.unread
            cut += [f"{tool}, {what.lower()}"] if size.cut else []
            rows.append((tool, what, size.files, readable(size.bytes), size.oldest or "-", size.newest or "-", how))
            if template.endswith("\\.claude\\projects"):
                mine = path / project_folder(self.inv.project.folder)
                own = measure(mine, self.limit) if mine.is_dir() else Size()
        limits = ["Only the places this report knows are listed. Copies in a backup or at the AI company are not on this PC.",
                  "Deleting here does not delete what the AI company keeps; that is done in your account there.", "Nothing was opened or deleted."]
        if not rows:
            return Answer(8, QUESTION, NOT_SHOWN, "None of the places this report knows holds AI data.", limits=limits)
        if cut:
            limits.insert(0, f"More than {self.limit:,} files, counted only up to there: {'; '.join(cut)}.")
        if unread:
            limits.insert(0, f"{unread} file(s) or folder(s) could not be read.")
        facts = [("Places with AI data", len(rows)), ("Together", readable(total))]
        if own is not None:
            facts.append(("Claude Code chats of this project", f"{own.files} file(s), {readable(own.bytes)}" if own.files else "none under the usual name"))
        table = {"title": "Places", "columns": ["Tool", "What", "Files", "Size", "Oldest", "Newest", "How to delete it"], "rows": [tuple(map(str, r)) for r in rows]}
        return Answer(8, QUESTION, PARTLY if cut or unread else SHOWN, f"{readable(total)} of AI data in {len(rows)} place(s) on this PC.", facts, [table], limits)
