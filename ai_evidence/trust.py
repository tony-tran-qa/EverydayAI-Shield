"""Question 3 (who approved it?) and question 7 (can the records be trusted, and how far back do they go?)."""
from __future__ import annotations

from collections import Counter
from datetime import datetime
from pathlib import Path

import approvals
import logchain
import signed_approvals
from gate import chained

from . import linking, prompts
from .activity import day_files, file_day
from .model import NOT_SHOWN, PARTLY, SHOWN, Answer, day_list

Q3 = "Who approved it?"
Q7 = "Can the records be trusted, and how far back do they go?"


def _local(text):
    try:
        return datetime.fromisoformat(text).astimezone()
    except (TypeError, ValueError):
        return None


def approval_rows(rows, period, now, signed=None) -> list:
    """Decisions made up to the end of the period, newest first: (day, program, action, decision, state, scope)."""
    newest, out, checked = set(), [], approvals.reviews(rows)
    for r in reversed(rows):
        when = _local(r.get("ts"))
        if when is None or when.date() > period.last or r.get("lasts") == "review":
            continue
        key, standing = (r.get("app"), r.get("action")), r.get("lasts") == "standing"
        ends = _local(r.get("expires"))
        if r.get("lasts") == "limited":
            state = "taken back" if r.get("decision") == "revoked" else f"until {ends:%Y-%m-%d %H:%M}" if ends else "no end time"
            if (signed or {}).get(r.get("id")) and r.get("decision") != "revoked" and checked.get(r.get("id")) != "disputed":
                state += ", signed by you" if signed[r["id"]] == "signed" else ", changed after you signed it"
            elif checked.get(r.get("id")):
                state += f", {checked[r['id']]} by you"
        elif not standing:
            state = "one session only"
        elif key in newest:
            state = "replaced"
        elif r.get("expires") and (ends is None or ends <= now):
            state = "expired"
        else:
            state = "standing"
        if standing:
            newest.add(key)
        if (not standing or state in ("replaced", "expired")) and when.date() not in period:
            continue                                     # it was over before the period, or its end cannot be placed in it
        out.append((when.date().isoformat(), str(r.get("app")), str(r.get("id") or r.get("action")), str(r.get("decision")), state, str(r.get("scope"))))
    return out


def approvals_answer(log, period, work, now, prompts=None) -> Answer:
    """`work` holds the actions that needed an approval; this fills in which of them had one."""
    limits = ["Which actions need an approval is decided by fixed rules on the command text (needs.toml). Reading files and running tests need none.",
              "Reported: the AI tool wrote down what the owner said. Seen: a program saw the answer. Confirmed: the owner confirmed it in Shield (AI Evidence tab). Signed: the owner signed it there with his PIN, finger or face, or signed ahead what this chat may delete and stop. A disputed one does not count, nor one that was changed after it was signed.",
              "A yes or no given inside Claude Code counts only while its answers are recorded (gate/README.md). It is worked out: asked, and then run, is a yes."]
    if prompts and prompts.problem:
        limits.insert(0, prompts.problem)
    problem, actions, titles = log.problem(), work.actions, {i: t for i, t, *_rest in work.needs}
    given = [] if problem else log.rows()
    signed = signed_approvals.states(given, signed_approvals.book_of(log))[0]
    linking.resolve(actions, given, signed)
    linked = [a for a in actions if not a.state]
    facts = [("Actions that needed an approval", len(actions)), ("Of these, with a valid approval", len(linked)),
             ("Signed / confirmed / seen / reported", " / ".join(str(sum(a.strength == s for a in linked)) for s in linking.STRENGTHS))]
    if prompts and prompts.refused:
        facts.append(("Asked in Claude Code and not run: no, or cancelled", prompts.refused))
    tables = []
    if actions:
        kinds = Counter(k for a in actions for k in a.needs)
        good = Counter(k for a in linked for k in a.needs)
        tables.append({"title": "What needed an approval", "columns": ["Kind", "Actions", "With a valid approval"], "rows": [(titles.get(k, str(k)), n, good[k]) for k, n in kinds.most_common()]})
    if prompts and prompts.kinds:
        order = [k.id for k in work.rules]
        tables.append({"title": "Claude Code requests, by kind (one request can have several)", "columns": ["Kind", "Requests", "Asked you", "Yes", "No or cancelled", "Allowed by a setting"],
                       "rows": [(next((r.title for r in work.rules if r.id == k), k), *(prompts.kinds[k][c] for c in ("requests", "asked", "yes", "no", "setting")))
                                for k in sorted(prompts.kinds, key=lambda k: order.index(k) if k in order else len(order))]})
    reasons = Counter(a.state for a in actions if a.state)
    if reasons:
        tables.append({"title": "Why the others are not linked", "columns": ["Reason", "Actions"], "rows": reasons.most_common()})
    if problem:
        return Answer(3, Q3, NOT_SHOWN, f"The approvals cannot be relied on: {problem}.", facts, tables, limits)
    rows = approval_rows(given, period, now, signed)
    if rows:
        tables.append({"title": "Decisions", "columns": ["Date", "Program", "Action", "Decision", "State", "Scope"], "rows": rows})
    if not actions:
        return Answer(3, Q3, PARTLY if rows else NOT_SHOWN, "No action in these records needed an approval by the rules used here.", facts, tables, limits)
    strong = all(a.strength != "reported" for a in linked)
    return Answer(3, Q3, NOT_SHOWN if not linked else SHOWN if len(linked) == len(actions) and strong else PARTLY,
                  f"{len(linked)} of {len(actions)} action(s) that needed an approval have a valid one on record.", facts, tables, limits)


def trust_answer(folder, log, period, today, gate=None) -> tuple:
    """-> (Answer, {"prints": [(file, rows, last chain value)], "days": {day: (chained, not chained)}, "missing": days without a file since the first})."""
    folder = Path(folder)
    limits = ["Whoever controls this PC could rebuild a whole log and its check values. Only a copy of the fingerprints kept somewhere else would show that.",
              "This covers the AI Activity log, the approvals log and the agent gate's logs, not other files."]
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
    if gate is not None and (names := prompts.names_in(gate, period)):
        wrong = chained.problems(gate, names)
        facts.append(("Agent gate's logs", f"{len(wrong)} problem(s)" if wrong else "intact"))
        if wrong:
            gaps.append(f"The agent gate's logs were changed after they were written: {len(wrong)} problem(s).")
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
