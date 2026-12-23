"""Which AI actions needed the owner's approval, and which of them carry a valid one?

An AI tool puts the number of the approval in its command, as a comment:   # approval A-0007
The command is in the activity log, so the number ties the action to the row in the approvals log. A number alone proves nothing: the row
must exist, say yes, cover this kind of action, and be valid at that moment.
"""
from __future__ import annotations

import re
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

RULES = Path(__file__).with_name("needs.toml")
SAME_ACTION = timedelta(seconds=10)         # the program start, the script text and the system monitor each log one action
STRENGTHS = ("confirmed", "seen", "reported")
_START = r"(?:^|[;&|({]\s*|\n\s*)"
_TAG = re.compile(r"(?m)#[ \t]*approval[ \t]+((?:A-\d{4,}[ ,]*)+)")
_NUMBER = re.compile(r"A-\d{4,}")


def load_needs(path=RULES) -> list:
    """[(id, title, [patterns], [exceptions])]"""
    def build(patterns):
        return [re.compile(p.replace("{start}", _START), re.M) for p in patterns]
    with open(path, "rb") as fh:
        return [(n["id"], n["title"], build(n["any"]), build(n.get("unless", ()))) for n in tomllib.load(fh)["need"]]


def needs_of(command: str, needs) -> list:
    text = command.lower()
    return [i for i, _t, patterns, unless in needs if any(p.search(text) for p in patterns) and not any(p.search(text) for p in unless)]


def tags_of(command: str) -> list:
    return sorted({n for m in _TAG.finditer(command) for n in _NUMBER.findall(m[1])})


@dataclass
class Action:
    when: datetime
    sha: str
    needs: list
    tags: list
    day: str
    state: str = ""                      # "" when approved, else why not
    strength: str = ""


@dataclass
class Collector:
    """Keeps only when, what kind, and which numbers. Never the command."""
    needs: list = field(default_factory=load_needs)
    actions: list = field(default_factory=list)
    _last: dict = field(default_factory=dict)

    def see(self, row, day: str):
        key = row.command_sha1 or row.command
        last, self._last[key] = self._last.get(key), row.ts
        if last is not None and row.ts - last <= SAME_ACTION:
            return
        kinds = needs_of(row.command, self.needs)
        if kinds:
            self.actions.append(Action(row.ts, key, kinds, tags_of(row.command), day))


def _time(text):
    try:
        return datetime.fromisoformat(text).astimezone()
    except (TypeError, ValueError):
        return None


def _why_not(row, action, used) -> str:
    """'' when this approval covers the action's time and count."""
    given, ends = _time(row.get("ts")), _time(row.get("expires"))
    if row.get("decision") != "approved":
        return "the answer was no"
    if given is None or action.when < given:
        return "given after the action"
    if ends is None or action.when > ends:
        return "expired"
    if row.get("uses") and used >= row["uses"]:
        return "used up"
    return ""


def resolve(actions, rows):
    """Fill in state and strength of every action, from the rows of an intact approvals log."""
    given = {r["id"]: r for r in reversed(rows) if r.get("lasts") == "limited" and r.get("id")}       # the first row with a number is the approval
    ended = {r["id"]: _time(r.get("ts")) for r in reversed(rows) if r.get("lasts") == "limited" and r.get("decision") == "revoked"}
    used = Counter()
    for action in sorted(actions, key=lambda a: a.when):
        good, problems = {}, []
        for tag in action.tags:
            row = given.get(tag)
            if row is None:
                problems.append("unknown number")
                continue
            why = _why_not(row, action, used[tag])
            if not why and tag in ended and (ended[tag] is None or action.when >= ended[tag]):
                why = "taken back"
            if why:
                problems.append(why)
            else:
                good[tag] = row
        covered = {k: [t for t, r in good.items() if k in (r.get("covers") or ())] for k in action.needs}
        missing = [k for k, tags in covered.items() if not tags]
        if missing:
            action.state = problems[0] if problems else "does not cover this" if action.tags else "no approval number"
            continue
        first = {tags[0] for tags in covered.values()}
        used.update(first)
        ranks = [STRENGTHS.index(s) if (s := good[t].get("strength")) in STRENGTHS else len(STRENGTHS) - 1 for t in first]
        action.state, action.strength = "", STRENGTHS[max(ranks)]                      # as strong as the weakest approval it rests on
