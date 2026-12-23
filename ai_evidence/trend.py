"""The trend: each report adds one line to history.jsonl, and the page shows the days and what changed since the last report.

The lines are only added, and chained like the activity log, so an edited history shows. Nothing is guessed: a measure gets better only
when more is recorded or a rule in origin.py explains more.
"""
from __future__ import annotations

import json
from pathlib import Path

import logchain

from . import VERSION

FILE_NAME = "history.jsonl"
DAY_FIELDS = ("ai", "started", "program", "unexplained", "chained", "unchained", "needed", "approved", "security", "privacy")
MEASURES = (("explained", "Records in this project whose origin is known"), ("linked", "Actions that needed an approval and have one"),
            ("chained", "Records covered by the tamper check"), ("silent", "Days with commits but no AI record"), ("missing", "Days without records since the first one"),
            ("security", "AI actions about security"), ("privacy", "AI actions about privacy"))
COUNTS = ("silent", "missing", "security", "privacy")
SHOWN_DAYS = 31


def share(part, whole):
    """Percent with one decimal, or None when there is nothing to divide. Never rounds up to 100."""
    if not whole:
        return None
    return 100.0 if part == whole else min(round(100 * part / whole, 1), 99.9)


def measure(days: dict, silent: int, missing: int) -> dict:
    """The five measures from {day: {DAY_FIELDS: count}}."""
    total = {k: sum(d.get(k, 0) for d in days.values()) for k in DAY_FIELDS}
    known = total["ai"] + total["started"] + total["program"]
    return {"explained": share(known, known + total["unexplained"]), "linked": share(total["approved"], total["needed"]),
            "chained": share(total["chained"], total["chained"] + total["unchained"]), "silent": silent, "missing": missing, "security": total["security"], "privacy": total["privacy"]}


def read(folder, project_name) -> tuple:
    """-> (earlier lines of this project, '' or what is wrong with the file)"""
    path = Path(folder) / FILE_NAME
    rows = [r for r, _n, _d in logchain.read_lines(path)]
    broken = bool(logchain.scan_file(path)[0])
    mine = [r for r in rows if r and r.get("project") == project_name and isinstance(r.get("measures"), dict) and isinstance(r.get("days"), dict)]
    return mine, "The trend file was changed outside the program." if broken else ""


def add(folder, project_name, period, measures, days, made) -> dict:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / FILE_NAME
    chains = logchain.chains_of(r for r, _n, _d in logchain.read_lines(path) if r)
    row = {"made": made, "version": VERSION, "project": project_name, "period": [period.first.isoformat(), period.last.isoformat()], "measures": measures, "days": days}
    row["chain"] = logchain.chain_value(chains[-1] if chains else "", row)
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return row


def all_days(earlier, days) -> dict:
    """Every day seen so far, newest count wins. Days whose log was deleted since stay in the trend."""
    out = {}
    for row in earlier:
        out.update({k: v for k, v in row["days"].items() if isinstance(v, dict)})
    out.update(days)
    return dict(sorted(out.items()))


def previous(earlier, made) -> dict | None:
    """The report to compare with: the newest from an earlier day, so running it twice in a row does not hide the change; else the newest."""
    older = [r for r in earlier if str(r.get("made"))[:10] != made[:10]]
    return (older or earlier or [None])[-1]


def _text(key, value) -> str:
    if value is None:
        return "nothing to measure"
    return str(value) if key in COUNTS else f"{value:g}%"


def tables(earlier, measures, days, made) -> list:
    """What the page shows: the measures then and now, and the last days."""
    last = previous(earlier, made)
    head = f"Last report ({str(last.get('made'))[:16]})" if last else "Last report"
    then = last["measures"] if last else {}
    rows = [(label, _text(k, then.get(k)) if last else "none yet", _text(k, measures[k])) for k, label in MEASURES]
    out = [{"title": "What to improve, then and now", "columns": ["Measure", head, "Now"], "rows": rows}]
    seen = list(all_days(earlier, days).items())[-SHOWN_DAYS:]
    if seen:
        out.append({"title": "Day by day", "columns": ["Day", "By AI", "Started by AI", "Other programs", "Unexplained", "Origin known", "Tamper check", "Approved"],
                    "rows": [(day, *(d.get(k, 0) for k in DAY_FIELDS[:4]), *(_text(k, measure({day: d}, 0, 0)[k]) for k in ("explained", "chained", "linked"))) for day, d in seen]})
    return out


def notes(earlier, problem, period, made) -> list:
    out = [problem] if problem else []
    if not earlier:
        return [*out, "This is the first line of the trend. Run the report again, for example weekly, to see the change."]
    last = previous(earlier, made)
    if last.get("version") != VERSION:
        out.append(f"The last report was made by version {last.get('version')}. Part of a change can come from the new way of counting.")
    if last.get("period") != [period.first.isoformat(), period.last.isoformat()]:
        out.append("The last report covered other dates.")
    return out
