"""Questions of AI tools that the owner answers in Shield, with exactly what is asked in front of him. His yes is signed at the moment he gives it (docs/OWN_SIGNATURE.md).

A yes that is given in a chat is written down by the one who asked. Here it is the other way round: the tool writes down the question, the owner signs it, and Shield writes the approval. So the approval
says exactly what he saw. When the question shows a command, the approval counts for that command and for no other.

One file for each question that waits, in %USERPROFILE%\\EverydayAI\\questions. A question that nobody answered is gone after an hour.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta
from pathlib import Path

import approvals
import state_file
from own_signature.book import BookError
from own_signature.lines import Part, digest, plain

from . import linking

KIND = "questions"
LASTS, MOST = timedelta(hours=1), 10                  # how long a question waits, and how many are shown at once
LONGEST = {"who": 40, "scope": 300, "why": 300, "command": 20_000}
FIELDS = {"who", "covers", "scope", "why", "hours", "uses", "command", "asked"}
_ID = re.compile(r"[0-9a-f]{12}")


def default_root(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("USERPROFILE") or env.get("HOME") or ".") / "EverydayAI" / "questions"


def wrong_with(q) -> str:
    """What is wrong with a question, or ""."""
    kinds = {i for i, *_rest in linking.load_needs()}
    if not isinstance(q, dict) or set(q) != FIELDS or not all(isinstance(q[k], str) for k in (*LONGEST, "asked")) or not isinstance(q["covers"], list):
        return "it cannot be read"
    if any(len(q[k]) > longest for k, longest in LONGEST.items()) or not all(q[k].strip() for k in ("who", "scope", "why")):
        return "it needs a name, a scope and a reason, and none of them, nor the command, may be too long"
    if not q["covers"] or not all(isinstance(k, str) and k in kinds for k in q["covers"]):
        return f"it must name kinds of action: {', '.join(sorted(kinds))}"
    if isinstance(q["hours"], bool) or not isinstance(q["hours"], (int, float)) or not 0 < q["hours"] <= approvals.MAX_HOURS or type(q["uses"]) is not int or not 0 <= q["uses"] <= 1000:
        return f"it must end after at most {approvals.MAX_HOURS} hours, and say how many actions it covers (0: as many as the time allows)"
    return ""


class Questions:
    def __init__(self, root=None, log=None, clock=lambda: datetime.now().astimezone()):
        self.root, self.log, self._clock = Path(root) if root else default_root(), log or approvals.ApprovalLog(), clock

    # ---- the tool that asks

    def ask(self, who: str, covers, scope: str, why: str, hours: float = 1.0, uses: int = 1, command: str = "") -> str:
        """Write the question down. -> its id. It allows nothing. ValueError when it is not in order."""
        q = {"who": who, "covers": sorted(set(covers)), "scope": scope, "why": why, "hours": hours, "uses": uses, "command": command, "asked": self._clock().isoformat()}
        if why_not := wrong_with(q):
            raise ValueError(why_not)
        one = _id(q)
        state_file.save(self.root / f"{one}.json", json.dumps(q, indent=1, ensure_ascii=False))
        return one

    def answer(self, one: str) -> dict | None:
        """The owner's answer: the row in the approvals log, or None as long as there is none."""
        return next((r for r in self.log.rows() if r.get("question") == one), None)

    # ---- the owner, in Shield

    def names(self) -> set:
        """What lies in the folder, without reading it: to see every few seconds whether something new is there."""
        try:
            return {p.stem for p in self.root.glob("*.json")}
        except OSError:
            return set()

    def waiting(self) -> dict:
        """{id: question}, the oldest first. One that is not in order, or older than an hour, is not shown."""
        found = {}
        for path in self.root.glob("*.json") if self.root.is_dir() else ():
            try:
                q = json.loads(path.read_text(encoding="utf-8"))
                asked = None if wrong_with(q) or path.stem != _id(q) else datetime.fromisoformat(q["asked"])
            except (OSError, ValueError, TypeError, RecursionError):
                continue
            if asked and asked.tzinfo and timedelta(0) <= self._clock() - asked + timedelta(seconds=5) <= LASTS:
                found[path.stem] = q
        return dict(sorted(found.items(), key=lambda x: x[1]["asked"])[:MOST])

    def part(self, ids) -> Part:
        """What is signed for these. BookError when one of them does not wait any more."""
        now = self.waiting()
        if not ids or any(i not in now for i in ids):
            raise BookError("Nothing was signed: a question does not wait any more. Look at it again")
        return Part(KIND, "Yes to: " + "; ".join(spoken(now[i]) for i in ids), {i: digest(plain(now[i])) for i in ids}, {i: now[i] for i in ids})

    def answered(self, part: Part) -> list:
        """After the signature: the approvals are written down. -> [row]"""
        rows = [self._write(i, q, "approved") for i, q in part.data.items()]
        for i in part.data:
            self._drop(i)
        return rows

    def refuse(self, one: str) -> dict:
        """The owner says no. That needs no PIN: nothing is allowed by it."""
        q = self.waiting().get(one)
        if q is None:
            raise BookError("This question does not wait any more")
        row = self._write(one, q, "denied")
        self._drop(one)
        return row

    def _write(self, one: str, q: dict, decision: str) -> dict:
        try:
            return self.log.give(f"{'Yes' if decision == 'approved' else 'No'}, in Shield, to: {q['why']}", q["covers"], q["scope"], q["hours"], uses=q["uses"], app=q["who"], decision=decision,
                                 more={"question": one, **({"command": linking.exact(q["command"])} if q["command"].strip() else {})})
        except (ValueError, RuntimeError) as exc:
            raise BookError(f"The answer could not be written in the approvals log: {exc}") from exc

    def _drop(self, one: str):
        try:
            (self.root / f"{one}.json").unlink(missing_ok=True)
        except OSError:
            pass                                      # it has its answer; a file that stays is gone after an hour


def _id(q: dict) -> str:
    return digest(plain(q))[:12]


def titles(covers) -> str:
    names = {i: title for i, title, *_rest in linking.load_needs()}
    return ", ".join(names.get(k, k) for k in covers)


def spoken(q: dict) -> str:
    return f"{q['who']} may: {titles(q['covers'])}; for {q['scope']}; {often(q)}" + ("; only the command that was shown" if q["command"].strip() else "")


def often(q: dict) -> str:
    return (f"{'once' if q['uses'] == 1 else str(q['uses']) + ' times'}" if q["uses"] else "as often as needed") + f" within {q['hours']:g} hour(s)"


def shown(q: dict) -> str:
    """All that the owner has to read before he signs."""
    return (f"{q['who']} asks for your yes: {titles(q['covers'])}\n\nFor: {q['scope']}\nIt says why: {q['why']}\nHow often: {often(q)} after your signature\n\n"
            + (f"Your yes counts for exactly this command and for no other:\n\n{q['command']}" if q["command"].strip() else
               "It did not show the command itself. Your yes covers every command of these kinds until it ends or is used up."))


def fits(row: dict, q: dict, signed: str) -> bool:
    """Is this row in the approvals log what the owner signed, and not more?"""
    try:
        ends = datetime.fromisoformat(signed) + timedelta(hours=q["hours"], minutes=10)              # the row is written after the PIN, and that can take a while
        return (row.get("decision") == "approved" and row.get("covers") == q["covers"] and row.get("scope") == q["scope"] and row.get("uses") == q["uses"] and row.get("app") == q["who"]
                and row.get("command", "") == (linking.exact(q["command"]) if q["command"].strip() else "") and datetime.fromisoformat(row["expires"]) <= ends)
    except (KeyError, TypeError, ValueError):
        return False
