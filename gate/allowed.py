"""May this run now? What a command does, the fixed rules of the gate, and what the owner signed. For the gate in front of MCP servers (in_front.py).

Only what is signed counts here. An approval that an AI tool wrote down itself would open the gate for the one who wrote it.
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

import approvals
import chat_permits
import signed_approvals
from ai_evidence import linking, said

from . import engine
from .commands import MAX_TEXT

LOG = "tools"                                         # tools-2026-05-20.jsonl: one line for each call of a tool that came to the gate
LONGEST, OVERLAP = 100_000, 2_000                     # characters of a command
KIND_OF = {"G07": "secrets", "G08": "settings"}       # what is asked for when a rule of the gate says "ask"; the other ones are about packages


@dataclass(frozen=True)
class Answer:
    decision: str                                     # allow, ask or deny
    needs: tuple = ()                                 # the kinds of action in it that need a yes
    why: str = ""
    by: tuple = ()                                    # what allows it: numbers of approvals, or the chat that you signed for


class Judge:
    def __init__(self, folder, log=None, book=None, chats=None, clock=lambda: datetime.now().astimezone()):
        self.folder, self.log, self.clock = Path(folder), log or approvals.ApprovalLog(), clock
        self.book = book or signed_approvals.book_of(self.log)
        self.chats = chats or chat_permits.Chats(book=self.book)
        self._rules, self._needs = engine.load_rules(), linking.load_needs()
        self._never = {r["id"] for r in self._rules["rule"] if r["verdict"] == "deny"}

    def look(self, text: str) -> Answer:
        if len(text) > LONGEST:
            return Answer("deny", (), f"it is longer than {LONGEST:,} characters, so nobody can read it before he says yes")
        found = [r for at in range(0, max(len(text), 1), MAX_TEXT - OVERLAP) for r in engine.judge("PowerShell", {"command": text[at:at + MAX_TEXT]}, self._rules).reasons]
        needs = linking.needs_of(text, self._needs)
        if never := [title for i, title in found if i in self._never]:
            return Answer("deny", tuple(needs), "; ".join(dict.fromkeys(never)))
        more = [k for k in dict.fromkeys(KIND_OF.get(i, "install") for i, _title in found) if k not in needs]
        if not needs and not more:
            return Answer("allow")
        now, all_ = self.clock(), (*needs, *more)
        permit = chat_permits.active(self.chats.permits(), said.who(text), now)
        if permit and not more and not permit.leaves(text, self._needs):
            return Answer("allow", all_, "", (f"signed for {permit.name}",))
        return self._approved(text, all_, now)

    def _approved(self, text: str, needs: tuple, now: datetime) -> Answer:
        """By an approval whose number stands in the command, or by one for exactly this command, which needs no number."""
        if problem := self.log.problem():
            return Answer("ask", needs, problem)
        rows, exact = self.log.rows(), linking.exact(text)
        mine = {r["id"] for r in rows if r.get("command") == exact and r.get("lasts") == "limited" and r.get("id")}
        action = linking.Action(now, exact, list(needs), sorted({*linking.tags_of(text), *mine}), "", exact=frozenset({exact}))
        signed = signed_approvals.states(rows, self.book)[0]
        linking.resolve([action], rows, signed, self.used(now))
        if action.state:
            return Answer("ask", needs, action.state)
        if action.strength != "signed":
            return Answer("ask", needs, f"{', '.join(action.by)} is not signed by you")
        return Answer("allow", needs, "", action.by)

    def used(self, now: datetime) -> Counter:
        """How often each approval opened the gate since yesterday. An approval lasts 24 hours at most."""
        used = Counter()
        for row in calls(self.folder, now, 2):
            if row.get("ran") is True and isinstance(row.get("by"), list):
                used.update(n for n in row["by"] if isinstance(n, str))
        return used


def calls(folder, now: datetime, days: int) -> list:
    """The lines of the gate's log of the last days, the oldest first. One that cannot be read is passed over: agent_gate_hooks tells about it."""
    out = []
    for back in range(days - 1, -1, -1):
        try:
            text = (Path(folder) / f"{LOG}-{now - timedelta(days=back):%Y-%m-%d}.jsonl").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                out.append(row)
    return out
