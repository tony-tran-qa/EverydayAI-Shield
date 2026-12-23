"""One call that runs the engine over an activity folder: the wiring every app needs, kept in one place.

The command line (`python -m ai_sanity run`), the Handler and the Shield all do the same four steps: load the signatures, read the
allowlist, read the day files, run the engine. Apps call `run_folder()` instead of repeating them, so a change (a new source, a
second allowlist, a SQLite store) is made once here and every app gets it with the next copy of the package.

`folder_fingerprint()` is the cheap "did anything change since the last run" key for an app that runs on a schedule: the names, sizes
and modification times of the day files that would be read, plus the allowlist's. The engine's result depends on nothing else (the
rule files are fixed for the life of the process), so an unchanged fingerprint means a run would return the same findings.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from .allowlist import Allowlist
from .engine import Engine, RunResult
from .loader import load_signatures
from .sinks import FindingSink
from .sources import DEFAULT_MAX_FILES, DEFAULT_MAX_ROWS, DEFAULT_PATTERN, DayFileSource


def run_folder(folder, *, allowlist_path=None, max_files: int = DEFAULT_MAX_FILES, max_rows: int = DEFAULT_MAX_ROWS,
               sink: FindingSink | None = None, now: datetime | None = None, context: dict | None = None) -> RunResult:
    """Run every signature over the newest `max_files` day files in `folder`. Read-only over the folder and the allowlist.

    Problems (an unreadable folder, a changed rule file, a signature without input) come back inside the result, not as exceptions;
    see `RunResult.healthy`. A missing allowlist file is an empty allowlist. `context` carries run-time settings for rules that need them
    (for example {"protected_roots": [folders]} for S03); a rule whose setting is missing is reported not_run, not clean."""
    allowlist = Allowlist.load(allowlist_path) if allowlist_path else Allowlist()
    engine = Engine.from_loaded(load_signatures(), allowlist, context)
    return engine.run(DayFileSource(folder, max_files=max_files, max_rows=max_rows), sink, now)


def _stat(path: Path):
    try:
        info = path.stat()
        return (path.name, info.st_size, info.st_mtime_ns)
    except OSError:
        return (path.name, None, None)


def folder_fingerprint(folder, allowlist_path=None, max_files: int = DEFAULT_MAX_FILES, pattern: str = DEFAULT_PATTERN) -> tuple:
    """A hashable key that changes when a day file that would be read, or the allowlist, changes. Never raises."""
    folder = Path(folder)
    try:
        files = sorted(folder.glob(pattern))[-max(1, int(max_files)):] if folder.is_dir() else []
    except OSError:
        files = []
    allow = _stat(Path(allowlist_path)) if allowlist_path else None
    return (str(folder), int(max_files), tuple(_stat(p) for p in files), allow)


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def ordered(findings) -> list:
    """High severity first, then newest first (two stable sorts: time, then severity)."""
    by_time = sorted(findings, key=lambda f: f.refs[0].get("ts", "") if f.refs else "", reverse=True)
    return sorted(by_time, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))


def problems(result: RunResult) -> list:
    """Every reason a run cannot be called fully checked, as sentences (empty when it can). Same wording in every app."""
    found = list(result.load_problems) + [f"rule file: {m}" for m in result.integrity] + list(result.allowlist_problems)
    if result.source_problem:
        found.append(f"activity folder: {result.source_problem}")
    found += [f"{o.signature_id} had no rows from its input sources, so it could not judge anything" for o in result.outcomes if o.state == "no_input"]
    if result.quarantined:
        found.append(f"{result.quarantined} stored row(s) did not fit the record layout and were skipped")
    return found
