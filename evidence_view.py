"""What the AI Evidence tab shows, as data: the numbered approvals an AI tool wrote down in the owner's name, and the report runner.

No window code here. Nothing is read until the tab is opened, and the report reads the activity log only when its button is pressed.
"""
from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import approvals
import review
import signed_approvals
import state_file
from process_utils import run_hidden

BASE_DIR = Path(__file__).resolve().parent
USE = BASE_DIR / "history" / "approval_use.json"        # written by the check command_approvals: each use of each approval, and what did not fit
KNOWN = BASE_DIR / "history" / "command_approvals.json"      # that check's list of commands that the owner knows about
SHOWN = 100                                  # newest approvals listed at once; the log keeps them all
TO_CHECK, ALL = "To check", "All"
FILTERS = {TO_CHECK: ("", "changed", "differs"), "Confirmed": ("confirmed",), "Signed": ("signed",), "Disputed": ("disputed",), ALL: None}      # what the Show: menu offers -> how a line stands
DAYS = 30
TIME_LIMIT = 300
REPORT_LINE = "Report: "


@dataclass(frozen=True)
class Use:
    """What Windows' own log says about the use of one approval."""
    text: str = ""
    differs: str = ""                        # what it was used for besides, as long as the owner did not say that he knows about it
    waits: tuple = ()                        # the keys of these commands


@dataclass(frozen=True)
class Entry:
    number: str
    given: str
    author: str                              # who wrote the row
    covers: str
    scope: str
    words: str
    state: str                               # active until, ended, taken back, the answer was no
    review: str                              # "", "confirmed", "signed", "disputed", or "changed" after it was signed
    digest: str = field(default="", compare=False)      # SHA-256 of the line, so that exactly what is shown is signed
    use: Use = field(default=Use(), compare=False)

    @property
    def stands(self) -> str:
        """Which badge it gets. What does not add up stays in sight, also under a signature: "these are my words" does not say that they were followed."""
        return "differs" if self.use.differs and self.review not in ("disputed", "changed") else self.review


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


def _answer(checked, signed) -> str:
    """"I didn't say this" stands above a signature; a signature above "I said this"."""
    return checked if checked == "disputed" else signed or checked or ""


def used(path=None, known=None) -> dict:
    """{number: Use}. {} when that is not known."""
    try:
        done = review.load_known(known or KNOWN)
        return {str(n): _use([(str(w), str(k), str(s), k in done or bool(ok)) for w, k, s, ok in rows]) for n, rows in (state_file.read(path or USE, dict) or {}).items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, review.ReviewError):
        return {}


def _use(rows) -> Use:
    if not rows:
        return Use("Self-check: no command with this number was seen yet. The log is collected every half hour.")
    wrong, known = (list(dict.fromkeys(s for _w, _k, s, ok in rows if s and ok is which)) for which in (False, True))
    text = [f"Self-check: used {'once' if len(rows) == 1 else f'{len(rows)} times'}, last {_shown(max((t for r in rows if (t := _time(r[0]))), default=None))}."]
    text += [f"NOT AS WRITTEN: {', '.join(wrong)}."] if wrong else []
    text += [f"You know about: {', '.join(known)}."] if known else []
    return Use(" ".join(text if wrong or known else [*text, "Each time after your yes, for this kind of action, and in time."]), ", ".join(wrong), tuple(k for _w, k, s, ok in rows if s and not ok))


def settle(entry: Entry, path=None) -> bool:
    """The owner knows what this approval was used for besides. The same list as Check and accept on the card Command Approvals, so it is settled in both places. ReviewError when it cannot be written down."""
    return review.know(path or KNOWN, review.Item(entry.number, "", (), "", events=entry.use.waits), "I know about it (said in the AI Evidence tab)")


def entries(rows, now, signed=None, use=None) -> list:
    """Every numbered approval, newest first. `signed`: {number: "signed" or "changed"} (signed_approvals.states). `use`: what used() gives."""
    checked, digests, taken_back, given = approvals.reviews(rows), signed_approvals.digests(rows), {}, {}
    for r in rows:
        if r.get("lasts") != "limited" or not r.get("id"):
            continue
        if r.get("decision") == "revoked":
            taken_back.setdefault(r["id"], _time(r.get("ts")))
        else:
            given.setdefault(r["id"], r)
    return [Entry(i, _shown(_time(r.get("ts"))), str(r.get("app") or "unknown"), ", ".join(map(str, r.get("covers") or ())) or "nothing",
                  str(r.get("scope") or ""), str(r.get("words") or ""), _state(r, taken_back, now), _answer(checked.get(i), (signed or {}).get(i)), digests.get(i, ""), (use or {}).get(i) or Use())
            for i, r in reversed(given.items())]


def matching(found, chosen: str) -> list:
    answers = FILTERS[chosen]
    return [e for e in found if answers is None or e.stands in answers]


def filter_labels(found) -> dict:
    """{value: "To check (14)"}: every choice says how many lines it holds, so a filter never hides one silently."""
    return {chosen: f"{chosen} ({len(matching(found, chosen))})" for chosen in FILTERS}


def by_day(shown) -> list:
    """[(day, its approvals)] in the order given, the newest day first."""
    days: dict = {}
    for e in shown:
        days.setdefault(e.given[:10] if e.given[:1].isdigit() else "No date", []).append(e)
    return list(days.items())


def open_days(days, today: str, clicked: dict) -> set:
    """Today is open, or else the newest day; older days are folded. What the owner clicked wins."""
    names = [day for day, _items in days]
    first = today if today in names else names[0] if names else ""
    return {day for day in names if clicked.get(day, day == first)}


def summary(found, chosen: str = ALL) -> str:
    if not found:
        return "No numbered approvals yet."
    count = {name: len(matching(found, name)) for name in FILTERS}
    more = f" The newest {SHOWN} of these are listed." if len(matching(found, chosen)) > SHOWN else ""
    return f"{len(found)} approval(s): {count[TO_CHECK]} to check, {count['Confirmed']} confirmed, {count['Signed']} signed, {count['Disputed']} disputed.{more}"


def empty_text(found, chosen: str) -> str:
    if not found:
        return "When an AI tool writes down a permission you gave it, the line appears here."
    return "Nothing to check: every line has your answer, and none was used for something else. Choose All to see every line." if chosen == TO_CHECK else f"No line here. Choose {ALL} to see every line."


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
