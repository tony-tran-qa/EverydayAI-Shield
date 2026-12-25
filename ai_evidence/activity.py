"""Question 2: what did AI do in this project? Counts from the Handler's AI Activity day files and the agent gate's log.

The files are read line by line and only counted. A command's text is matched against the project folder and then dropped: it can hold
private data, so it never reaches the report.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from ai_sanity.records import from_row

from . import linking, moves, origin, said
from .model import NOT_SHOWN, PARTLY, SHOWN, Answer, day_list

QUESTION = "What did AI do in this project?"
ACTIONS = ("ps5", "ps7", "proc", "sysmon", "reported")      # other sources are status lines of the collector itself
SELF_REPORTED = "reported"
LABELS = {"claude dsk": "Claude, through the desktop app (seen by Windows)", "claude-cld": "Claude cloud session (its own report)"}      # the Handler's actor names


@dataclass
class Tally:
    problem: str = ""
    files: list = field(default_factory=list)           # day files read
    unreadable: int = 0
    ai_all: int = 0                                      # rows by a named AI tool, anywhere on this PC
    ai: Counter = field(default_factory=Counter)         # in the project: 'path' or 'name' -> rows
    started: int = 0                                     # rows without an actor that an AI tool's command started
    programs: Counter = field(default_factory=Counter)   # rows without an actor, by the known program that started them
    unexplained: Counter = field(default_factory=Counter)            # the rest, by the parent's file name
    self_reported: int = 0
    cut_short: int = 0                                   # AI rows whose text was cut before it was stored and that did not match
    commands: set = field(default_factory=set)
    seen: dict = field(default_factory=dict)             # a command Windows logged -> who gave it, in its own words, or ''
    work: linking.Collector = field(default_factory=linking.Collector)           # the actions that need an approval
    actors: Counter = field(default_factory=Counter)
    tools: Counter = field(default_factory=Counter)
    directions: Counter = field(default_factory=Counter)         # which way, in the AI tool's own words
    packages: dict = field(default_factory=dict)         # (registry, name) -> what moves.see notes
    days: dict = field(default_factory=dict)             # day -> Counter of ai, started, program, unexplained

    @property
    def in_project(self) -> int:
        return sum(self.ai.values())

    @property
    def unknown(self) -> int:
        return sum(self.unexplained.values())


def file_day(path) -> date | None:
    """ai-activity-2026-01-31.jsonl or gate-2026-01-31.jsonl -> that day."""
    try:
        return date.fromisoformat(Path(path).stem[-10:])
    except ValueError:
        return None


def day_files(folder, pattern, period, margin=0) -> list:
    """Files of the period. `margin` also takes the day before it and every later file: a row can be collected after the day it happened."""
    found = [(file_day(p), p) for p in sorted(Path(folder).glob(pattern))]
    first = period.first - timedelta(days=margin)
    return [p for day, p in found if day and first <= day and (margin or day <= period.last)]


def is_ai(actor: str) -> bool:
    return bool(actor) and actor != "unknown"


def tally(folder, project, period, names=None, pattern="ai-activity-*.jsonl", signed_ahead=None) -> Tally:
    out, tracer = Tally(), origin.Tracer(names)
    out.work.signed_ahead = signed_ahead
    if not Path(folder).is_dir():
        out.problem = "The AI Activity folder was not found"
        return out
    for path in day_files(folder, pattern, period, margin=1):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                rows = [r for r in (_row(line, out) for line in fh if line.strip()) if r]
            for row in sorted(rows, key=lambda r: (r.ts, not is_ai(r.actor))):       # one day at a time; a child cannot come before its parent
                _count(row, out, project, period, tracer)
            out.files.append(path.name)
        except OSError as exc:
            out.problem = f"{path.name} could not be read ({type(exc).__name__})"
    return out


def _row(line, out):
    try:
        row, _reason = from_row(json.loads(line))
    except ValueError:
        row = None
    if row is None:
        out.unreadable += 1
    return row


def _count(row, out, project, period, tracer):
    ai = is_ai(row.actor)
    kind, label = tracer.see(row, ai)                    # every row, so a process is followed from outside the project or the period too
    day = row.ts.astimezone().date()
    if day not in period or row.source not in ACTIONS:
        return
    where = project.match(row.command + "\n" + row.parent)
    out.ai_all += ai
    if not where:
        out.cut_short += ai and row.truncated
        return
    counts = out.days.setdefault(day.isoformat(), Counter())
    if not ai:
        counts["started" if kind == origin.AI else kind] += 1
        if kind == origin.AI:
            out.started += 1
        else:
            (out.programs if kind == origin.PROGRAM else out.unexplained)[label] += 1
        return
    counts["ai"] += 1
    out.ai[where] += 1
    out.self_reported += row.source == SELF_REPORTED
    out.actors[row.actor] += 1
    out.tools[row.tool_type or row.source] += 1
    out.commands.add(row.command_sha1 or row.command)
    moves.see(out, row, day.isoformat())
    if row.source != SELF_REPORTED:                      # a report repeats an action Windows logged
        key = row.command_sha1 or row.command
        out.seen[key] = out.seen.get(key) or said.who(row.command)
        out.work.see(row, day.isoformat())


def commit_days(folder) -> set:
    """Local days on which something was committed in this copy of the project, from Git's own log file. No program is started."""
    out = set()
    try:
        text = (Path(folder) / ".git" / "logs" / "HEAD").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    for m in re.finditer(r"> (\d{9,11}) [+-]\d{4}\tcommit\b", text):
        out.add(datetime.fromtimestamp(int(m[1]), timezone.utc).astimezone().date())
    return out


def silent_days(t, commits, held) -> list:
    """Days with a commit and a log, on which no record ties an AI tool to the project."""
    busy = {day for day, c in t.days.items() if c["ai"] or c["started"]}
    return sorted(d for d in commits if d in held and d.isoformat() not in busy)


def gate_counts(folder, period) -> Counter:
    """How many tool calls the agent gate judged in the period, by decision. Whole PC: its log does not say which project a call was for."""
    out = Counter()
    for path in day_files(folder, "gate-????-??-??.jsonl", period):
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict) and row.get("decision") in ("allow", "ask", "deny"):
                    out[row["decision"]] += 1
        except OSError:
            continue
    return out


def answer(t: Tally, gate: Counter, silent=()) -> Answer:
    names = {k.id: k.title for k in t.work.rules}
    limits = ["One action can leave up to three log records (the program start, the script text, the system monitor), so records are not actions.",
              "Only actions whose command or parent names the project folder are counted. Work an AI tool did there without naming the folder is missing.",
              "Actions inside a vendor's cloud leave no record on this PC: only what the AI tool wrote down itself is here. What came from there can be checked as files, not as actions.",
              "File changes made without a command are not in these logs."]
    if t.problem and not t.files:
        return Answer(2, QUESTION, NOT_SHOWN, f"{t.problem}. EverydayAI-Handler keeps these records; nothing can be shown without them.", limits=limits)
    by_who = Counter(t.seen.values())
    silent_commands = by_who.pop("", 0)
    facts = [("Log records by AI tools in this project", t.in_project), ("Different commands in them", len(t.commands)),
             ("Named the folder in full / only by name", f"{t.ai['path']} / {t.ai['name']}"),
             ("Commands Windows logged / of these, with a line that says who and why", f"{len(t.seen)} / {len(t.seen) - silent_commands}"),
             ("Reported by the AI tool itself, not seen by Windows", t.self_reported),
             ("Records those commands started (found by process number)", t.started), ("Records by other known programs", sum(t.programs.values())),
             ("Unexplained: they name the project, nothing says who started them", t.unknown),
             ("Log records by AI tools on this whole PC", t.ai_all)]
    if gate:
        facts.append(("Agent gate, whole PC: fine / would ask / would refuse", f"{gate['allow']} / {gate['ask']} / {gate['deny']}"))
    gaps = []
    if t.problem:
        gaps.append(t.problem + ".")
    if t.unreadable:
        gaps.append(f"{t.unreadable} log line(s) could not be used.")
    if t.unknown:
        gaps.append(f"{t.unknown} record(s) name the project, but nothing says who acted. They may be you, a program or an AI tool.")
    if silent:
        gaps.append(f"{len(silent)} day(s) have commits but no AI record: {day_list(silent)}. Either no AI tool was used, or it worked in a way these logs do not see.")
    if t.cut_short:
        gaps.append(f"{t.cut_short} long AI command(s) were stored cut short, so a mention of the project may be lost.")
    tables = [{"title": title, "columns": [column, "Commands" if column == "Who" else "Records"], "rows": rows} for title, column, rows in (
        ("By AI tool", "Actor", [(LABELS.get(a, a), n) for a, n in t.actors.most_common()]), ("Who gave the command, in its own words", "Who", by_who.most_common(15)), ("By kind of operation (one action can have several)", "Kind", [(names[k], t.work.kinds[k]) for k in names if t.work.kinds[k]]),
        ("By program", "Program", t.tools.most_common(15)), ("Other known programs", "Program", t.programs.most_common()), ("Unexplained, by the program that started them", "Started by", t.unexplained.most_common(15)))
        if rows]
    if not t.in_project:
        return Answer(2, QUESTION, NOT_SHOWN, "No log record ties an AI tool to this project in this period.", facts, tables, gaps + limits)
    return Answer(2, QUESTION, PARTLY if gaps else SHOWN,
                  f"AI tools left {t.in_project} log record(s) in this project on {sum(1 for c in t.days.values() if c['ai'])} day(s).", facts, tables, gaps + limits)
