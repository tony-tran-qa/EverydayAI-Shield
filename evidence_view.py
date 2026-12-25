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
import signed_approvals
import state_file
from process_utils import run_hidden

BASE_DIR = Path(__file__).resolve().parent
USE = BASE_DIR / "history" / "approval_use.json"        # written by the check command_approvals: how often each approval was used, and what did not fit
SHOWN = 100                                  # newest approvals listed at once; the log keeps them all
TO_CHECK, SELF, ALL = "To check", "Self-checked", "All"
UNDONE_EASILY = {"install", "service"}       # only these can do without the owner's answer. What is published, sent or gone, settings, administrator rights, his activity log, and every kind added later wait for him
FILTERS = {TO_CHECK: ("", "changed"), SELF: ("self",), "Confirmed": ("confirmed",), "Signed": ("signed",), "Disputed": ("disputed",), ALL: None}      # what the Show: menu offers -> how it stands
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
    review: str                              # "", "confirmed", "signed", "disputed", or "changed" after it was signed
    digest: str = field(default="", compare=False)      # SHA-256 of the line, so that exactly what is shown is signed
    use: str = field(default="", compare=False)         # what Shield itself saw: was it used as it was written?
    settled: bool = field(default=False, compare=False)  # it was, and for a kind of action that can be taken back: the owner is not asked

    @property
    def stands(self) -> str:
        """The owner's answer, or "self" when Shield checked it and does not need one."""
        return self.review or ("self" if self.settled else "")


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


def used(path=None) -> dict:
    """{number: (what Windows' own log says about its use, in words; was it used, and each time as written)}. {} when that is not known."""
    try:
        return {str(n): (_use(u), bool(u["used"]) and not u["wrong"]) for n, u in (state_file.read(path or USE, dict) or {}).items()}
    except (OSError, KeyError, TypeError, AttributeError):
        return {}


def _use(u) -> str:
    if not u["used"]:
        return "Self-check: no command with this number was seen yet. The log is collected every half hour."
    times = "once" if u["used"] == 1 else f"{int(u['used'])} times"
    return f"Self-check: used {times}, last {u['last']}. " + (f"NOT AS WRITTEN: {', '.join(map(str, u['wrong']))}." if u["wrong"] else "Each time after your yes, for this kind of action, and in time.")


def _settled(row, use) -> tuple:
    """(what is said about its use, does it need no answer). Shield can tell that an approval was used as it was written, not that the owner said the words: so what cannot be taken back is still shown to him."""
    text, fits = use or ("", False)
    return text, fits and bool(row.get("covers")) and set(map(str, row["covers"])) <= UNDONE_EASILY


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
                  str(r.get("scope") or ""), str(r.get("words") or ""), _state(r, taken_back, now), _answer(checked.get(i), (signed or {}).get(i)), digests.get(i, ""), *_settled(r, (use or {}).get(i)))
            for i, r in reversed(given.items())]


def matching(found, chosen: str) -> list:
    answers = FILTERS[chosen]
    return [e for e in found if answers is None or e.stands in answers]


def to_sign(days, is_open) -> dict:
    """{number: SHA-256} of the lines that can be signed now: those on an open day, so what is folded and not seen is never signed. Not what is disputed, signed or changed."""
    return {e.number: e.digest for day, items in days if day in is_open for e in items if e.review in ("", "confirmed") and e.digest}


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
    return f"{len(found)} approval(s): {count[TO_CHECK]} to check, {count[SELF]} self-checked, {count['Confirmed']} confirmed, {count['Signed']} signed, {count['Disputed']} disputed.{more}"


def empty_text(found, chosen: str) -> str:
    if not found:
        return "When an AI tool writes down a permission you gave it, the line appears here."
    return "Nothing to check: what needs your answer has it, and the rest was used as it was written. Choose All to see every line." if chosen == TO_CHECK else f"No line here. Choose {ALL} to see every line."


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
