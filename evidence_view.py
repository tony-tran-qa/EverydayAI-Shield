"""What the AI Evidence tab shows, as data: the numbered approvals an AI tool wrote down in the owner's name, and the report runner.

No window code here. Nothing is read until the tab is opened, and the report reads the activity log only when its button is pressed.
"""
from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import approvals
from process_utils import run_hidden

BASE_DIR = Path(__file__).resolve().parent
SHOWN = 100                                  # newest approvals on the page; the log keeps them all
DAYS = 30
TIME_LIMIT = 300
REPORT_LINE = "Report: "


@dataclass(frozen=True)
class Entry:
    number: str
    given: str
    author: str                              # who wrote the row
    covers: str
    scope: str
    words: str
    state: str                               # active until, ended, taken back, the answer was no
    review: str                              # "", "confirmed" or "disputed"


def _time(text):
    try:
        return datetime.fromisoformat(text).astimezone()
    except (TypeError, ValueError):
        return None


def _shown(when) -> str:
    return f"{when:%Y-%m-%d %H:%M}" if when else "no readable time"


def _state(row, taken_back, now) -> str:
    ends = _time(row.get("expires"))
    if row.get("decision") != "approved":
        return "the answer was no"
    if row["id"] in taken_back:
        return f"taken back {_shown(taken_back[row['id']])}"
    if ends is None:
        return "no readable end time"
    return f"{'active until' if now <= ends else 'ended'} {_shown(ends)}"


def entries(rows, now) -> list:
    """Every numbered approval, newest first."""
    checked, taken_back, given = approvals.reviews(rows), {}, {}
    for r in rows:
        if r.get("lasts") != "limited" or not r.get("id"):
            continue
        if r.get("decision") == "revoked":
            taken_back.setdefault(r["id"], _time(r.get("ts")))
        else:
            given.setdefault(r["id"], r)
    return [Entry(i, _shown(_time(r.get("ts"))), str(r.get("app") or "unknown"), ", ".join(map(str, r.get("covers") or ())) or "nothing",
                  str(r.get("scope") or ""), str(r.get("words") or ""), _state(r, taken_back, now), checked.get(i) or "")
            for i, r in reversed(given.items())]


def summary(found) -> str:
    if not found:
        return "No numbered approvals yet."
    count = {s: sum(e.review == s for e in found) for s in ("", *approvals.REVIEWS)}
    more = f" The newest {SHOWN} are shown." if len(found) > SHOWN else ""
    return f"{len(found)} approval(s): {count['']} not checked by you, {count['confirmed']} confirmed, {count['disputed']} disputed.{more}"


# ---- the report

@dataclass(frozen=True)
class Outcome:
    path: str                                # "" when no report was made
    lines: tuple                             # the answer to each question, or the reason


def make_report(folder, run=run_hidden) -> Outcome:
    """Run `python -m ai_evidence` for one project folder, last 30 days. Reads only; writes into the report folder."""
    try:
        done = run([sys.executable, "-B", "-m", "ai_evidence", str(folder), "--days", str(DAYS)], cwd=str(BASE_DIR), capture_output=True, text=True,
                   encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL, timeout=TIME_LIMIT)
    except subprocess.TimeoutExpired:
        return Outcome("", (f"The report was stopped after {TIME_LIMIT // 60} minutes.",))
    except OSError as exc:
        return Outcome("", (f"The report could not be started ({type(exc).__name__}).",))
    lines = (done.stdout or "").splitlines()
    path = next((x[len(REPORT_LINE):].strip() for x in reversed(lines) if x.startswith(REPORT_LINE)), "")
    if done.returncode or not path:
        last = next((x.strip() for x in reversed([*lines, *(done.stderr or "").splitlines()]) if x.strip()), "no message")
        return Outcome("", (f"No report was made: {last}",))
    return Outcome(path, tuple(x for x in lines if x[:1].isdigit()))
