"""Question 2: what did AI do in this project? Counts from the Handler's AI Activity day files and the agent gate's log.

The files are read line by line and only counted. A command's text is matched against the project folder and then dropped: it can hold
private data, so it never reaches the report.
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from ai_sanity.records import from_row

from .model import NOT_SHOWN, PARTLY, SHOWN, Answer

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
    unknown: int = 0                                     # rows that name the project and no actor
    self_reported: int = 0
    cut_short: int = 0                                   # AI rows whose text was cut before it was stored and that did not match
    commands: set = field(default_factory=set)
    actors: Counter = field(default_factory=Counter)
    tools: Counter = field(default_factory=Counter)
    days: Counter = field(default_factory=Counter)

    @property
    def in_project(self) -> int:
        return sum(self.ai.values())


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


def tally(folder, project, period, pattern="ai-activity-*.jsonl") -> Tally:
    out = Tally()
    if not Path(folder).is_dir():
        out.problem = "The AI Activity folder was not found"
        return out
    for path in day_files(folder, pattern, period, margin=1):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.strip():
                        _count(line, out, project, period)
            out.files.append(path.name)
        except OSError as exc:
            out.problem = f"{path.name} could not be read ({type(exc).__name__})"
    return out


def _count(line, out, project, period):
    try:
        row, _reason = from_row(json.loads(line))
    except ValueError:
        row = None
    if row is None:
        out.unreadable += 1
        return
    day = row.ts.astimezone().date()
    if day not in period or row.source not in ACTIONS:
        return
    ai, where = is_ai(row.actor), project.match(row.command + "\n" + row.parent)
    out.ai_all += ai
    if not where:
        out.cut_short += ai and row.truncated
        return
    if not ai:
        out.unknown += 1
        return
    out.ai[where] += 1
    out.self_reported += row.source == SELF_REPORTED
    out.actors[row.actor] += 1
    out.tools[row.tool_type or row.source] += 1
    out.days[day.isoformat()] += 1
    out.commands.add(row.command_sha1 or row.command)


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


def answer(t: Tally, gate: Counter) -> Answer:
    limits = ["One action can leave up to three log records (the program start, the script text, the system monitor), so records are not actions.",
              "Only actions whose command or parent names the project folder are counted. Work an AI tool did there without naming the folder is missing.",
              "Actions inside a vendor's cloud, and file changes made without a command, are not in these logs."]
    if t.problem and not t.files:
        return Answer(2, QUESTION, NOT_SHOWN, f"{t.problem}. EverydayAI-Handler keeps these records; nothing can be shown without them.", limits=limits)
    facts = [("Log records by AI tools in this project", t.in_project), ("Different commands in them", len(t.commands)),
             ("Named the folder in full / only by name", f"{t.ai['path']} / {t.ai['name']}"),
             ("Reported by the AI tool itself, not seen by Windows", t.self_reported),
             ("Records that name the project but no actor", t.unknown),
             ("Log records by AI tools on this whole PC", t.ai_all)]
    if gate:
        facts.append(("Agent gate, whole PC: fine / would ask / would refuse", f"{gate['allow']} / {gate['ask']} / {gate['deny']}"))
    gaps = []
    if t.problem:
        gaps.append(t.problem + ".")
    if t.unreadable:
        gaps.append(f"{t.unreadable} log line(s) could not be used.")
    if t.unknown:
        gaps.append(f"{t.unknown} record(s) name the project but not who acted. They may be you, a program or an AI tool.")
    if t.cut_short:
        gaps.append(f"{t.cut_short} long AI command(s) were stored cut short, so a mention of the project may be lost.")
    tables = [{"title": title, "columns": [column, "Records"], "rows": rows} for title, column, rows in (
        ("By AI tool", "Actor", [(LABELS.get(a, a), n) for a, n in t.actors.most_common()]), ("By program", "Program", t.tools.most_common(15)), ("By day", "Day", sorted(t.days.items())))
        if rows]
    if not t.in_project:
        return Answer(2, QUESTION, NOT_SHOWN, "No log record ties an AI tool to this project in this period.", facts, tables, gaps + limits)
    return Answer(2, QUESTION, PARTLY if gaps else SHOWN,
                  f"AI tools left {t.in_project} log record(s) in this project on {len(t.days)} day(s).", facts, tables, gaps + limits)
