"""
Check: ai_activity_chain
Tells you when the AI Activity log (kept by EverydayAI-Handler) has been edited, shortened or had rows added by hand.

FAIL - at least one day file has a break the Handler's "Accept breaks" button has not accepted:
         * changed:    a row was edited, removed or moved (it no longer follows the row before it)
         * no chain:   a row without a chain value after the chain had started (added by hand)
         * unreadable: a line that is not readable data
         * cut:        the end of a day file was cut off or replaced
         * a day file named in the heads file is gone and the Handler's own clean-up did not delete it
WARN - the chain has not started (no stored row has a chain value yet: the Handler has not run since it got this feature, or
       the folder is not the Handler's), or chain-heads.json is damaged (cut-off ends cannot be seen until the Handler writes again).
PASS - every checked day file follows its chain, and the end of each is where the heads file says it should be.
SKIP - the AI Activity folder does not exist or has no day files (set `activity_dir`, see below).

Read-only. It reads the newest `max_files` day files and chain-heads.json and writes nothing. A day file that has not changed since it was
last verified (same size, same modification time, same entry in the heads file) is not read again for `max_cache_age_seconds` (default
6 hours; 0 = read everything on every scan), so a long retention (the Handler keeps 180 days by default) costs one full pass and after that
only today's file and anything that was touched. The chain logic is logchain.py,
the same file the Handler writes the chain with.

Settings (config.json -> checks -> ai_activity_chain): enabled, severity (default HIGH), activity_dir (default
%USERPROFILE%\\EverydayAI-Handler\\ai-activity, the Handler's own default; set it to the folder the Handler's
"AI Activity folder" setting points at), max_files (default 200, the Handler's 180-day retention plus a margin), max_cache_age_seconds
(default 21600).
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import logchain
import review
from engine import CheckResult

CHECK_ID = "ai_activity_chain"
DEFAULTS = {
    "activity_dir": "%USERPROFILE%\\EverydayAI-Handler\\ai-activity",
    "max_files": 200,
    "max_cache_age_seconds": 21600,
}
SHOWN = 10          # break lines listed in the details

_CACHE: dict = {}   # folder -> {day file name: (key, checked at, verify result)}; lives as long as the app runs, never written to disk


def _key(path: Path, heads: dict) -> tuple:
    """What a verify result depends on: the file as the disk shows it and what the heads file says about it."""
    st = path.stat()
    return (st.st_size, st.st_mtime_ns, json.dumps(heads["files"].get(path.name), sort_keys=True),
            json.dumps(sorted(heads["accepted"].get(path.name, ()))))


def verified_report(folder: Path, files: list, max_age: float, cache: dict | None = None, now: float | None = None) -> tuple:
    """logchain.check_folder over `files`, reading only the files whose key changed (or whose last read is older than `max_age`).
    -> (report in check_folder's shape, number read this time, number taken from the cache)."""
    cache = _CACHE if cache is None else cache
    now = time.monotonic() if now is None else now
    heads = logchain.load_heads(folder)
    mine = cache.setdefault(str(folder), {})
    reuse, todo = {}, []
    for path in files:
        key = _key(path, heads)                       # taken before reading: a change after this shows up as a new key next time
        hit = mine.get(path.name)
        if max_age > 0 and hit and hit[0] == key and 0 <= now - hit[1] < max_age:
            reuse[path.name] = hit[2]
        else:
            todo.append((path, key))
    report = logchain.check_folder(folder, only=[p for p, _k in todo])
    for path, key in todo:
        mine[path.name] = (key, now, report["files"][path.name])
    for gone in set(mine) - {p.name for p in files}:
        mine.pop(gone)
    report["files"] = {**reuse, **report["files"]}
    return report, len(todo), len(reuse)


def _cfg(config: dict) -> dict:
    return {**DEFAULTS, **config.get("checks", {}).get(CHECK_ID, {})}


def break_lines(report: dict) -> list:
    """Lines for the breaks still to deal with (the first few of each file), oldest file first, then the day files that are gone."""
    lines = [f"{name} row {b['row']} ({b['kind']}): {b['text']}" for name, res in sorted(report["files"].items()) for b in res["breaks"]]
    lines += [f"{name} (missing): the day file is gone and was not deleted by the Handler's clean-up" for name in report["missing"]]
    return lines


def review_items(config: dict) -> list:
    """What the check and accept window shows: the breaks still to deal with, read now."""
    cfg = _cfg(config)
    folder = Path(os.path.expandvars(cfg["activity_dir"]))
    try:
        return review.break_items(logchain.check_folder(folder, only=sorted(folder.glob(logchain.DEFAULT_PATTERN))[-max(1, int(cfg["max_files"])):]))
    except (OSError, ValueError) as exc:
        raise review.ReviewError(f"The log could not be read ({type(exc).__name__}).") from exc


def review_accept(config: dict, item, reason: str) -> bool:
    return review.accept_break(os.path.expandvars(_cfg(config)["activity_dir"]), item, reason)


def run(config: dict) -> CheckResult:
    cfg = _cfg(config)
    severity = config.get("checks", {}).get(CHECK_ID, {}).get("severity", "HIGH")
    folder = Path(os.path.expandvars(cfg["activity_dir"]))
    try:
        files = sorted(folder.glob(logchain.DEFAULT_PATTERN))[-max(1, int(cfg["max_files"])):] if folder.is_dir() else []
        if not files:
            return CheckResult(CHECK_ID, "SKIP", severity,
                               f"No AI Activity day files in {folder}; set checks.{CHECK_ID}.activity_dir in config.json to the Handler's AI Activity folder")
        report, read, cached = verified_report(folder, files, float(cfg["max_cache_age_seconds"]))
    except (OSError, ValueError) as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"Could not read the AI Activity log: {type(exc).__name__}: {exc}")
    lines = break_lines(report)
    total = sum(r["open"] for r in report["files"].values()) + len(report["missing"])
    if total:
        more = total - min(SHOWN, len(lines))
        return CheckResult(CHECK_ID, "FAIL", severity, f"AI Activity log: {total} chain break(s), possible edit of the log",
                           lines[:SHOWN] + ([f"... and {more} more"] if more > 0 else []),
                           remediation="Press Check and accept on this card: it shows each change. If you made or expect the change, type a reason and accept it. "
                                       "If not, treat the log as altered and check who can write the folder. (EverydayAI-Handler offers the same: Accept breaks.)")
    rows = sum(r["rows"] for r in report["files"].values())
    legacy = sum(r["legacy"] for r in report["files"].values())
    accepted = sum(r["accepted"] for r in report["files"].values())
    detail = [f"{len(files)} day file(s) checked: {rows} chained row(s), {legacy} older row(s) from before the chain, {accepted} accepted break(s); {read} read this scan, {cached} unchanged since the last read"]
    if report["damaged"]:
        return CheckResult(CHECK_ID, "WARN", severity, f"{logchain.HEADS_NAME} is damaged; a cut-off end cannot be seen until the Handler writes again",
                           detail, remediation="Start EverydayAI-Handler (it keeps the damaged file as .bad and starts a new one).")
    if rows == 0:
        return CheckResult(CHECK_ID, "WARN", severity, "AI Activity log: the chain has not started (no stored row has a chain value)",
                           detail, remediation="Start EverydayAI-Handler with the AI Activity collector on; it chains every row it stores from then on.")
    return CheckResult(CHECK_ID, "PASS", severity, f"AI Activity log: chain intact ({rows} chained row(s) in {len(files)} file(s))", detail)
