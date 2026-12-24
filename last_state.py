"""The results of the last scan, kept in a small local file, so the window shows them at the next start while a new scan runs.

They are only shown. No check reads them, and the first complete scan replaces them. A file that is missing, damaged or from another version counts as none.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

VERSION = 1
FIELDS = ("check_id", "status", "severity", "message", "details", "remediation")
MAX_BYTES = 5 * 1024 * 1024


def save(path, results, when: str) -> None:
    """Raises OSError when it cannot be written."""
    path = Path(path)
    rows = [{f: getattr(r, f) for f in FIELDS} | {"details": [str(d) for d in r.details or []]} for r in results]
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({"version": VERSION, "when": when, "results": rows}, ensure_ascii=False), encoding="utf-8", errors="replace")
    os.replace(tmp, path)


def load(path, make, known) -> tuple:
    """(results, when) for the checks in `known`, or ([], ""). `make` builds one result from the fields."""
    try:
        path = Path(path)
        if path.stat().st_size > MAX_BYTES:
            return [], ""
        data = json.loads(path.read_text(encoding="utf-8"))
        if data["version"] != VERSION:
            return [], ""
        rows = [r for r in data["results"] if r["check_id"] in known]
        if not all(isinstance(r[f], list if f == "details" else str) for r in rows for f in FIELDS) or not isinstance(data["when"], str):
            return [], ""
        return [make(**{f: r[f] for f in FIELDS}) for r in rows], data["when"] if rows else ""
    except (OSError, ValueError, KeyError, TypeError):
        return [], ""


def overall(results) -> str:
    """The status of the whole list, worst first; an ERROR counts as a WARN."""
    found = {"WARN" if r.status == "ERROR" else r.status for r in results}
    return next((s for s in ("FAIL", "WARN-RISK", "WARN") if s in found), "PASS" if results else "UNKNOWN")
