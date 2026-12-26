"""Stores: where verdict records are kept. A Store has `append(record)`, `recent(limit)` and `keys()` (the file keys already recorded, so a
restart does not alert twice on the same file). JsonlStore is a size-rotated JSON-lines file; a SqliteStore can implement the same three
methods later and the pipeline will not notice.

Growth (estimate, not measured): a record is about 0.5 KB; one hundred flagged files a day is 50 KB a day. The file rotates at `max_bytes`
(default 5 MB) and keeps `backups` old files (default 5), so the folder stays under about 30 MB.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Protocol


class Store(Protocol):
    def append(self, record: dict) -> None: ...
    def recent(self, limit: int) -> list: ...
    def keys(self) -> set: ...


class JsonlStore:
    def __init__(self, path, max_bytes=5 << 20, backups=5):
        self.path, self.max_bytes, self.backups = Path(path), max_bytes, backups

    def _rotate(self) -> None:
        for n in range(self.backups, 0, -1):
            src = self.path if n == 1 else self.path.with_name(f"{self.path.name}.{n - 1}")
            dst = self.path.with_name(f"{self.path.name}.{n}")
            if src.exists():
                if n == self.backups and dst.exists():
                    dst.unlink()
                os.replace(src, dst)

    def append(self, record: dict) -> None:
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists() and self.path.stat().st_size + len(line.encode("utf-8")) > self.max_bytes:
            self._rotate()
        with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(line)

    def _read(self, path: Path) -> list:
        rows = []
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    row = json.loads(line)
                except ValueError:
                    continue                                       # a torn last line after a crash is skipped, not fatal
                if isinstance(row, dict):
                    rows.append(row)
        except OSError:
            pass
        return rows

    def recent(self, limit: int) -> list:
        """The newest `limit` records, reading older (rotated) files only as far as needed."""
        rows = self._read(self.path)
        n = 1
        while len(rows) < limit and n <= self.backups:
            older = self.path.with_name(f"{self.path.name}.{n}")
            if not older.exists():
                break
            rows = self._read(older) + rows
            n += 1
        return rows[-limit:]

    def keys(self) -> set:
        return {r["key"] for r in self.recent(10 ** 9) if "key" in r}
