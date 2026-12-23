"""What the owner answered when Claude Code asked, worked out from the gate's log and the answers log (gate/answers.py).

    asked, then ran        the owner said yes ("seen")
    asked, never ran       no, or cancelled: nothing happened, so nothing needed an approval
    not asked, ran         a setting or an earlier "always allow" let it through: no answer to this action
    not asked, never ran   stopped by a rule: nothing happened
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import logchain
from gate import chained

from . import linking
from .activity import day_files, file_day

ANSWERS = "answers-????-??-??.jsonl"
SLACK = timedelta(seconds=1)              # the gate writes whole seconds


@dataclass
class Prompts:
    actions: list = field(default_factory=list)          # linking.Action, for the ones that ran and needed an approval
    refused: int = 0
    kinds: dict = field(default_factory=dict)            # label -> Counter of requests, asked, yes, no, by a setting
    labelled: list = field(default_factory=list)         # (day, labels) of every request
    problem: str = ""


def _rows(folder, pattern, period):
    for path in day_files(folder, pattern, period):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                row = json.loads(line)
                row["when"] = datetime.fromisoformat(row["ts"]).astimezone()
            except (ValueError, KeyError, TypeError):
                continue
            yield row


def _broken(folder, period) -> bool:
    """True when a line of the gate's log or of the answers log was edited, removed or added by hand in this period."""
    try:
        return bool(chained.problems(folder, names_in(folder, period)))
    except OSError:
        return True


def names_in(folder, period) -> set:
    """The gate's day files of the period: the ones that are there and the ones that are remembered."""
    names = {p.name for p in Path(folder).glob(chained.PATTERN)} | set(logchain.load_heads(folder)["files"])
    return {n for n in names if (day := file_day(n)) and day in period}


def read(folder, project, period) -> Prompts:
    out = Prompts()
    calls = [r for r in _rows(folder, "gate-????-??-??.jsonl", period) if r.get("action") and project.match(f"{r.get('cwd') or ''}\n{r.get('text') or ''}")]
    if not calls:
        return out
    if _broken(folder, period):
        out.problem = "The agent gate's logs were changed outside the program, so the answers in Claude Code are not used."
    events = [] if out.problem else list(_rows(folder, ANSWERS, period))
    ran = {r["id"] for r in events if r.get("event") == "ran" and isinstance(r.get("id"), str)}
    watched = {r.get("session") for r in events}
    asked = set()
    for e in events:
        if e.get("event") == "asked":                    # the question has no call number: it belongs to the newest call with the same action
            same = [i for i, c in enumerate(calls) if i not in asked and c.get("session") == e.get("session") and c["action"] == e.get("action") and c["when"] <= e["when"] + SLACK]
            if same:
                asked.add(max(same, key=lambda i: calls[i]["when"]))
    for i, c in enumerate(calls):
        known, did_run = c.get("session") in watched, c.get("id") in ran
        day = c["when"].date().isoformat()
        found = [k for k in c.get("kinds") or () if isinstance(k, str)]
        out.labelled.append((day, found))
        end = ("yes" if did_run else "no") if i in asked else "setting" if did_run else ""
        for k in found:
            out.kinds.setdefault(k, Counter()).update(["requests", *(["asked"] if i in asked else []), *([end] if end else [])])
        if not c.get("needs"):
            continue
        if known and not did_run:
            out.refused += i in asked
            continue
        action = linking.Action(c["when"], c["action"], list(c["needs"]), list(c.get("tags") or ()), day)
        if known and i in asked:
            action.strength = "seen"
        else:
            action.untagged = "a setting allowed it, nobody was asked" if known else "Claude Code's answer was not recorded"
        out.actions.append(action)
    return out
