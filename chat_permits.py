r"""A permission that you sign once for a chat of an AI tool: what it may delete and stop, where, and until when.

The chat asks, in a file on this PC. You answer on the card Command Approvals, with your own signature (PIN, finger or face). From then on Shield recognises a command that says it is from this
chat (# who: ...) and that stays inside these limits, and asks nothing about it. Any other command is judged as before.

    python -m chat_permits --name "My chat" --delete C:\Work\Demo\build --program demo-app --days 7 --why "builds and tests the demo"

The name is the command's own word, so the name proves nothing. That is why only two kinds can be allowed ahead: deleting inside folders that you name, and stopping programs that you name. Both are
read from the text of the command (command_targets.py), and what cannot be told for certain is not covered. Publishing, installing, settings, sending data, administrator rights and your activity
log always need a yes of their own.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import command_targets
import state_file
from ai_evidence import linking, said
from own_signature.book import Book, BookError
from own_signature.lines import Part, digest, plain

KIND = "chats"
MAX_DAYS, MAX_LISTED, NAME = 31, 20, re.compile(r"[\w][\w .()-]{1,38}[\w)]")
FIELDS = {"name", "delete", "programs", "days", "why"}
PROGRAM = re.compile(r"[a-z0-9][a-z0-9._-]{4,59}")
TOO_WIDE = {"python", "pythonw", "powershell", "windows", "system", "program", "claude", "claude.exe", "chrome", "msedge", "firefox", "explorer", "svchost", "conhost", "desktop", "python.exe", "pythonw.exe",
            "powershell.exe", "explorer.exe", "chrome.exe", "users"}
NOT_THERE = ("windows", "program files", "program files (x86)", "programdata", "$recycle.bin", "system volume information")


@dataclass(frozen=True)
class Permit:
    name: str
    delete: tuple
    programs: tuple
    why: str
    since: datetime
    until: datetime

    def leaves(self, command: str, needs) -> list:
        """The kinds of action in this command that this permission does not cover."""
        return linking.needs_of(command_targets.without_deletes(command_targets.without_stops(command, self.programs), self.delete), needs)


@dataclass
class Found:
    name: str
    request: dict | None = None                       # what it asks for
    permit: Permit | None = None                      # the newest one that you signed
    all: list = field(default_factory=list)           # that one and the ones before it, each cut off where the next began or where you took it back
    problem: str = ""


def default_root(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("USERPROFILE") or env.get("HOME") or ".") / "EverydayAI" / "chats"


def _file(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") + "-" + digest(name.encode("utf-8"))[:8]


def wrong_with(data) -> str:
    """What is wrong with a request, or ""."""
    if not isinstance(data, dict) or set(data) != FIELDS or not all(isinstance(data[k], str) for k in ("name", "why")) or not all(isinstance(data[k], list) and all(isinstance(x, str) for x in data[k]) for k in ("delete", "programs")):
        return "its request cannot be read"
    if not NAME.fullmatch(data["name"]) or not data["why"].strip() or len(data["why"]) > 300:
        return "it needs a plain name and a short reason"
    if type(data["days"]) is not int or not 1 <= data["days"] <= MAX_DAYS:
        return f"it must end after 1 to {MAX_DAYS} days"
    if not data["delete"] and not data["programs"] or len(data["delete"]) + len(data["programs"]) > MAX_LISTED:
        return "it names nothing, or too much"
    for folder in data["delete"]:
        if why := _wide(folder):
            return f"{folder[:80]}: {why}"
    for program in data["programs"]:
        if not PROGRAM.fullmatch(program) or program in TOO_WIDE:
            return f"{program[:40]}: the name of a program must be its own, in small letters, and not one that many share"
    return ""


def _wide(folder: str) -> str:
    parts = folder.split("\\")
    if not re.fullmatch(r"[A-Za-z]:(?:\\[^\\/:*?\"<>|]+){2,}", folder) or ".." in parts or "." in parts:
        return "a folder is written in full and is at least two folders deep"
    low = [p.lower() for p in parts[1:]]
    if low[0] in NOT_THERE or (low[0] == "users" and len(low) < 4):
        return "this folder takes in too much, or belongs to Windows"
    if any(p in (".claude", ".ssh", ".git", "everydayai", ".gemini", ".codex") for p in low):
        return "keys, settings and signatures cannot be in it"
    return ""


class Chats:
    def __init__(self, root=None, book=None, clock=lambda: datetime.now().astimezone()):
        self.root, self._clock = Path(root) if root else default_root(), clock
        self.book = book or Book(self.root.parent / "signatures")

    def ask(self, request: dict) -> Path:
        """What a chat does: it writes down what it would like to be allowed. ValueError when that is not possible."""
        if why := wrong_with(request):
            raise ValueError(why)
        return state_file.write(self.root / f"{_file(request['name'])}.request.json", request)

    def look(self) -> list:
        """[Found], one for each chat. OSError or BookError when it cannot be told. What you signed stands in the book itself, so there is no other file that could be changed or lost."""
        out: dict = {}
        for name, since, permit in self._signed():
            one = out.setdefault(name, Found(name))
            one.all = [replace(p, until=min(p.until, since)) for p in one.all]                    # a newer one takes the place of the one before, whatever became of it
            one.problem = "" if permit else f"the permission that you signed on {since:%Y-%m-%d %H:%M} is not as you signed it any more, so it does not count"
            one.all += [permit] if permit else []
        for one in out.values():
            one.permit = one.all[-1] if one.all else None
        for path in sorted(self.root.glob("*.request.json")):
            data = _read(path)
            why = wrong_with(data) or ("" if path.name == f"{_file(data['name'])}.request.json" else "its file has another name")
            name = path.name if why else data["name"]
            one = out.setdefault(name, Found(name))
            one.problem, one.request = why, None if why else data
        return list(out.values())

    def _signed(self) -> list:
        """[(chat, when you signed, Permit until you took it back, or None when it is not there as it was signed)], the oldest first. Nothing when the book of signatures is not in order."""
        ends, out = self.book.ends(), []
        for line, part in self.book.parts_of(KIND):
            for name, sha in part.things.items():
                data, ended = (part.data[name], None) if part.data.get(name) else self._from_file(name, sha)
                permit = _permit(data) if digest(plain(data)) == sha else None
                for end in filter(None, (ended, ends.first(KIND, name, sha, line.when)) if permit else ()):
                    permit = replace(permit, until=min(permit.until, end))
                out.append((name, datetime.fromisoformat(line.when), permit))
        return out

    def _from_file(self, name: str, sha: str) -> tuple:
        """-> (permission, when you took it back or None). Before December 25, 2026 the book held only the SHA-256; the permission stood in a file next to the requests, and its end in another one."""
        path = self.root / f"{_file(name)}.{sha[:8]}.permit.json"
        mark = path.with_name(path.name.replace(".permit.json", ".ended"))
        try:
            return (_read(path) if path.is_file() else None), (datetime.fromisoformat(mark.read_text(encoding="ascii").strip()) if mark.exists() else None)
        except (OSError, ValueError, TypeError):                                                     # it was ended, and nobody can say when: then it never counted
            return _read(path), datetime.min.replace(tzinfo=timezone.utc)

    def part(self, requests: list) -> Part:
        """You say yes to these requests, as they were shown to you: this is what you sign for them. BookError when a chat asks for something else by now."""
        now, when = {f.name: f.request for f in self.look()}, self._clock().replace(microsecond=0)
        if not requests or any(now.get(r["name"]) != r for r in requests):
            raise BookError("Nothing was signed: a chat asks for something else now. Look at it again")
        permits = {r["name"]: {**r, "since": when.isoformat(), "until": (when + timedelta(days=r["days"])).isoformat()} for r in requests}
        return Part(KIND, "; ".join(f"{p['name']} may {spoken(p)}, until {p['until'][:16].replace('T', ' ')}" for p in permits.values()), {n: digest(plain(p)) for n, p in permits.items()}, permits)

    def answered(self, requests: list):
        """The question is gone after the answer. What was signed counts all the same when that does not work."""
        for r in requests:
            try:
                (self.root / f"{_file(r['name'])}.request.json").unlink()
            except OSError:
                pass

    def refuse(self, name: str):
        """You say no: the question is gone. The chat can ask again."""
        for one in self.look():
            if one.name == name and one.request:
                (self.root / f"{_file(name)}.request.json").unlink()

    def end(self, name: str) -> bool:
        """You take it back, from now on. That needs no PIN: less is allowed than before. False when nothing was allowed."""
        newest = [sha for _line, part in self.book.parts_of(KIND) for n, sha in part.things.items() if n == name]
        if not newest or active(self.permits(), name, self._clock()) is None:
            return False
        self.book.end(KIND, name, newest[-1])
        return True

    def permits(self) -> dict:
        """{chat: [Permit]}: everything that is signed and as it was signed, each with the time in which it counts. {} when it cannot be told."""
        try:
            return {f.name: f.all for f in self.look() if f.all}
        except (OSError, BookError):
            return {}


def active(permits: dict, name: str, when: datetime):
    """The permission that counts for this chat at that time, or None."""
    return next((p for p in permits.get(name, ()) if p.since <= when <= p.until), None)


def covered(command: str, when: datetime, permits: dict, needs, who: str = "") -> bool:
    """Is all of this command inside what you signed for the chat that it names, at that time?"""
    one = active(permits, who or said.who(command), when)
    return one is not None and not one.leaves(command, needs)


def spoken(request: dict) -> str:
    """What is asked for, in words."""
    return " and ".join(([f"delete inside {', '.join(request['delete'])}"] if request["delete"] else []) + ([f"stop {', '.join(request['programs'])}"] if request["programs"] else []))


def _permit(data: dict) -> Permit:
    return Permit(data["name"], tuple(data["delete"]), tuple(data["programs"]), data["why"], datetime.fromisoformat(data["since"]), datetime.fromisoformat(data["until"]))


def _read(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError):
        return None


def main(argv=None, chats=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m chat_permits", description="Asks the owner to sign what this chat may do without asking each time. It allows nothing by itself.")
    ap.add_argument("--name", required=True, help="the name in the who line of its commands")
    ap.add_argument("--delete", nargs="*", default=[], metavar="FOLDER", help="folders in which it may delete")
    ap.add_argument("--program", nargs="*", default=[], metavar="NAME", help="programs that it may stop, by a name that stands in their command line")
    ap.add_argument("--days", type=int, default=7, help=f"how long (default 7, at most {MAX_DAYS})")
    ap.add_argument("--why", required=True)
    args = ap.parse_args(argv)
    request = {"name": args.name, "delete": [d.rstrip("\\") for d in args.delete], "programs": [p.lower() for p in args.program], "days": args.days, "why": args.why}
    try:
        (chats or Chats()).ask(request)
    except (ValueError, OSError) as exc:
        print(f"Not asked: {exc}")
        return 2
    print(f"Asked: {args.name} would like to {spoken(request)}, for {args.days} day(s). Nothing is allowed until the owner signs it on the card Command Approvals.")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
