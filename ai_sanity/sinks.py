"""Where findings go. The engine only calls write_run(); a SQLite table or a UI list is one more class here."""
from __future__ import annotations

import json
import os
from abc import ABC, abstractmethod
from pathlib import Path


class FindingSink(ABC):
    @abstractmethod
    def write_run(self, summary: dict) -> None: ...


class MemorySink(FindingSink):
    def __init__(self):
        self.runs: list[dict] = []

    def write_run(self, summary: dict) -> None:
        self.runs.append(summary)


class JsonFileSink(FindingSink):
    """The latest run as one JSON file, replaced atomically (so the file is always whole and its size is bounded by max_findings).
    Findings are derived data: they can be regenerated from the logs, so nothing is appended or rotated."""
    def __init__(self, path, max_findings: int = 500):
        self.path, self.max_findings = Path(path), max_findings

    def write_run(self, summary: dict) -> None:
        data = dict(summary)
        for key in ("findings", "suppressed"):
            if len(data.get(key, [])) > self.max_findings:
                data[f"{key}_cut"] = len(data[key]) - self.max_findings
                data[key] = data[key][: self.max_findings]
        self.path.parent.mkdir(parents=True, exist_ok=True)         # --out some\new\folder\f.json must work the first time
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)
