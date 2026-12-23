"""Where records come from. The engine only knows the RecordSource interface, so a new store (a SQLite table, a network feed)
is one new class here and nothing else changes.

Every source is READ-ONLY and bounded: it never writes to the data it reads and it keeps at most max_rows rows in memory.
"""
from __future__ import annotations

import json
import sqlite3
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from .records import FIELDS, Record, from_row

DEFAULT_PATTERN = "ai-activity-*.jsonl"       # the Handler's day files
DEFAULT_MAX_FILES = 7
DEFAULT_MAX_ROWS = 50_000


@dataclass(frozen=True, slots=True)
class Quarantined:
    """A row that was not matched. Only where it was and why: never its content."""
    file: str
    line: int
    reason: str


class RecordSource(ABC):
    """records() returns every usable record, oldest first, and fills .quarantined and .problem."""
    def __init__(self):
        self.quarantined: list[Quarantined] = []
        self.problem = ""             # set when the store could not be read (missing folder, locked database ...)
        self.capped = False           # True when max_rows cut the data off (older rows were dropped)
        self.files_read = 0

    @abstractmethod
    def records(self) -> list[Record]: ...


def _order(records: list[Record]) -> list[Record]:
    return sorted(records, key=lambda r: (r.ts, r.file, r.line))


class DayFileSource(RecordSource):
    """The Handler's JSONL day files (one JSON object per line, one file per day)."""
    def __init__(self, folder, pattern: str = DEFAULT_PATTERN, max_files: int = DEFAULT_MAX_FILES,
                 max_rows: int = DEFAULT_MAX_ROWS):
        super().__init__()
        self.folder, self.pattern, self.max_files, self.max_rows = Path(folder), pattern, max_files, max_rows

    def records(self) -> list[Record]:
        out: list[Record] = []
        if not self.folder.is_dir():
            self.problem = "activity folder not found"
            return out
        try:
            files = sorted(self.folder.glob(self.pattern))[-self.max_files:]
        except OSError as exc:
            self.problem = f"activity folder not readable: {type(exc).__name__}"
            return out
        for path in reversed(files):                       # newest first, so the cap drops the oldest rows
            rows: list[Record] = []
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    for number, line in enumerate(fh, 1):
                        if not line.strip():
                            continue
                        try:
                            row = json.loads(line)
                        except ValueError:
                            self.quarantined.append(Quarantined(path.name, number, "not JSON"))
                            continue
                        record, reason = from_row(row, path.name, number)
                        if record is None:
                            self.quarantined.append(Quarantined(path.name, number, reason))
                        else:
                            rows.append(record)
            except OSError as exc:
                self.problem = f"{path.name} not readable: {type(exc).__name__}"
                continue
            self.files_read += 1
            room = self.max_rows - len(out)
            if len(rows) > room:
                rows, self.capped = rows[-room:] if room > 0 else [], True
            out.extend(rows)
            if self.capped:
                break
        return _order(out)


class SqliteSource(RecordSource):
    """The same records from a SQLite table with the Handler's `activity` columns (activity.SCHEMA). Opened read-only."""
    def __init__(self, path, table: str = "activity", max_rows: int = DEFAULT_MAX_ROWS):
        super().__init__()
        if not table.isidentifier():
            raise ValueError("table name must be a plain identifier")
        self.path, self.table, self.max_rows = Path(path), table, max_rows

    def records(self) -> list[Record]:
        out: list[Record] = []
        if not self.path.is_file():
            self.problem = "database not found"
            return out
        cols = ", ".join(FIELDS)
        sql = f"SELECT rowid, {cols} FROM {self.table} ORDER BY ts DESC LIMIT ?"      # table name checked above, values bound
        try:
            con = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True)
            try:
                fetched = con.execute(sql, (self.max_rows + 1,)).fetchall()
            finally:
                con.close()
        except sqlite3.Error as exc:
            self.problem = f"database not readable: {type(exc).__name__}"
            return out
        if len(fetched) > self.max_rows:
            fetched, self.capped = fetched[: self.max_rows], True
        self.files_read = 1
        for rowid, *values in fetched:
            record, reason = from_row(dict(zip(FIELDS, values)), self.path.name, rowid)
            if record is None:
                self.quarantined.append(Quarantined(self.path.name, rowid, reason))
            else:
                out.append(record)
        return _order(out)
