"""Question 3 (who approved it?) and question 7 (can the records be trusted, and how far back do they go?)."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

import logchain

from .activity import day_files, file_day
from .model import NOT_SHOWN, PARTLY, SHOWN, Answer, day_list

Q3 = "Who approved it?"
Q7 = "Can the records be trusted, and how far back do they go?"


def _local(text):
    try:
        return datetime.fromisoformat(text).astimezone()
    except (TypeError, ValueError):
        return None


def approval_rows(rows, period, now) -> list:
    """Decisions made up to the end of the period, newest first: (day, program, action, decision, state, scope)."""
    newest, out = set(), []
    for r in reversed(rows):
        when = _local(r.get("ts"))
        if when is None or when.date() > period.last:
            continue
        key, standing = (r.get("app"), r.get("action")), r.get("lasts") == "standing"
        ends = _local(r.get("expires"))
        if not standing:
            state = "one session only"
        elif key in newest:
            state = "replaced"
        elif r.get("expires") and (ends is None or ends <= now):
            state = "expired"
        else:
            state = "standing"
        if standing:
            newest.add(key)
        if state in ("replaced", "expired", "one session only") and when.date() not in period:
            continue                                     # it was over before the period, or its end cannot be placed in it
        out.append((when.date().isoformat(), str(r.get("app")), str(r.get("action")), str(r.get("decision")), state, str(r.get("scope"))))
    return out


def approvals_answer(log, period, ai_records, now) -> Answer:
    limits = ["An approval covers a program and a kind of action. No log links it to one single command yet, so this cannot say who approved a particular action.",
              "Yes or no answers given inside an AI tool's own window are kept by that tool, not here."]
    problem = log.problem()
    if problem:
        return Answer(3, Q3, NOT_SHOWN, f"The approvals cannot be relied on: {problem}.", limits=limits)
    rows = approval_rows(log.rows(), period, now)
    if not rows:
        return Answer(3, Q3, NOT_SHOWN, "No approval is on record for this period.", limits=limits)
    return Answer(3, Q3, PARTLY, f"{len(rows)} decision(s) by the owner are on record, but they are not linked to single actions.",
                  [("AI log records in this project with a linked approval", f"0 of {ai_records}")],
                  [{"title": "Decisions", "columns": ["Date", "Program", "Action", "Decision", "State", "Scope"], "rows": rows}], limits)


def trust_answer(folder, log, period, today) -> tuple:
    """-> (Answer, {"prints": [(file, rows, last chain value)], "days": {day: (chained, not chained)}, "missing": days without a file since the first})."""
    folder = Path(folder)
    limits = ["Whoever controls this PC could rebuild a whole log and its check values. Only a copy of the fingerprints kept somewhere else would show that.",
              "This covers the AI Activity log and the approvals log, not other files."]
    everything = sorted(folder.glob(logchain.DEFAULT_PATTERN)) if folder.is_dir() else []
    files = day_files(folder, logchain.DEFAULT_PATTERN, period) if everything else []
    if not files:
        return Answer(7, Q7, NOT_SHOWN, "There is no AI Activity day file for this period.", limits=limits), {"prints": [], "days": {}, "missing": 0}
    try:
        report = logchain.check_folder(folder, only=files)
        prints = [(p.name, report["files"][p.name]["rows"], (logchain.chains_of(r for r, _n, _d in logchain.read_lines(p) if r) or [""])[-1]) for p in files]
    except OSError as exc:
        return Answer(7, Q7, NOT_SHOWN, f"The AI Activity log could not be checked ({type(exc).__name__}).", limits=limits), {"prints": [], "days": {}, "missing": 0}
    held = {file_day(p) for p in files}
    gone = [n for n in report["missing"] if (day := file_day(n)) and day in period]
    total = {k: sum(r[k] for r in report["files"].values()) for k in ("rows", "legacy", "open", "accepted")}
    oldest = min(d for d in map(file_day, everything) if d)
    before = [d for d in period.days() if d < oldest]
    absent = [d for d in period.days() if d not in held and oldest < d <= today]
    extra = {"prints": prints, "days": {file_day(p).isoformat(): (report["files"][p.name]["rows"], report["files"][p.name]["legacy"]) for p in files}, "missing": len(absent)}
    problem = log.problem()
    facts = [("Days in the period / days with records", f"{len(period.days())} / {len(held)}"), ("Oldest record kept", f"{oldest.isoformat()} ({(today - oldest).days} days ago)"),
             ("Records that follow the tamper chain", total["rows"]), ("Breaks in the chain: open / accepted by the owner", f"{total['open'] + len(gone)} / {total['accepted']}"),
             ("Approvals log", problem or "intact")]
    gaps = []
    if before:
        gaps.append(f"The first {len(before)} day(s) of the period are before the first record kept ({oldest.isoformat()}). Nothing can be shown for them.")
    if absent:
        gaps.append(f"No records for {len(absent)} day(s): {day_list(absent)}. The PC may have been off, or the collector was not running.")
    if total["legacy"]:
        gaps.append(f"{total['legacy']} record(s) are from before the tamper chain started.")
    if total["accepted"]:
        gaps.append(f"{total['accepted']} break(s) were accepted by the owner.")
    if report["damaged"]:
        gaps.append("The chain's own check file is damaged, so a cut-off end would not be seen.")
    if problem:
        gaps.append(f"Approvals: {problem}.")
    table = [{"title": "Fingerprints (last chain value of each day; today's still changes)", "columns": ["Day file", "Records", "Fingerprint"], "rows": prints}]
    if total["open"] or gone:
        what = [f"{total['open']} open break(s)"] if total["open"] else []
        what += [f"{len(gone)} deleted day file(s)"] if gone else []
        return Answer(7, Q7, NOT_SHOWN, f"The log was changed after it was written: {' and '.join(what)}.", facts, table, gaps + limits), extra
    return Answer(7, Q7, PARTLY if gaps else SHOWN, f"No sign of editing in {total['rows']} record(s) over {len(held)} day(s).", facts, table, gaps + limits), extra
