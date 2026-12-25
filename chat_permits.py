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
from datetime import datetime, timedelta
from pathlib import Path

import command_targets
import state_file
from ai_evidence import linking, said
from own_signature.book import Book, BookError, digest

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
        rest = command_targets.without_stops(command, self.programs) if self.programs else command
        rest = command_targets.without_deletes(rest, self.delete) if self.delete else rest
        return linking.needs_of(rest, needs)


@dataclass
class Found:
    name: str
    request: dict | None = None                       # what it asks for, when that is not what is signed
    permit: Permit | None = None                      # the newest one, only when it is as it was signed
    all: list = field(default_factory=list)           # that one and the ones before it, each cut off where the next began or where you took it back
    changed: bool = False                             # there is a permission that nobody signed as it is now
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
        """[Found], one for each chat. OSError or BookError when it cannot be told."""
        if not self.root.is_dir():
            return []
        out, times = {}, self._signed()
        for path in sorted(self.root.glob("*.permit.json")):
            data = _read(path)
            name = data["name"] if isinstance(data, dict) and isinstance(data.get("name"), str) else path.name
            one, sha = out.setdefault(name, Found(name)), digest(_plain(data))
            if sha in times.get(name, ()) and path.name == f"{_file(name)}.{sha[:8]}.permit.json":
                one.all.append(self._as_it_ended(_permit(data), path))
            else:
                one.changed = True
        for one in out.values():
            one.all.sort(key=lambda x: x.since)
            one.all = [replace(x, until=min(x.until, y.since)) if y else x for x, y in zip(one.all, [*one.all[1:], None])]       # a newer one takes the place of the one before
            one.permit = one.all[-1] if one.all else None
        for path in sorted(self.root.glob("*.request.json")):
            data = _read(path)
            why = wrong_with(data) or ("" if path.name == f"{_file(data['name'])}.request.json" else "its file has another name")
            name = path.name if why else data["name"]
            one = out.setdefault(name, Found(name))
            one.problem, one.request = why, None if why else data
        return list(out.values())

    def _signed(self) -> dict:
        """{chat: [SHA-256 of each permission that was signed for it]}. {} when the book of signatures is not in order."""
        signed, wrong = self.book.check()
        out: dict = {}
        for line in signed if not wrong else []:
            for name, sha in line.things.items() if line.kind == KIND else ():
                out.setdefault(name, []).append(sha)
        return out

    def _as_it_ended(self, permit: Permit, path: Path) -> Permit:
        """The same one, until you took it back."""
        try:
            return replace(permit, until=min(permit.until, datetime.fromisoformat(path.with_name(path.name.replace(".permit.json", ".ended")).read_text(encoding="ascii").strip())))
        except FileNotFoundError:
            return permit
        except (OSError, ValueError, TypeError):
            return replace(permit, until=permit.since)

    def allow(self, requests: list):
        """You say yes to these requests, as they were shown to you: one PIN for all. -> (Signed, [Permit]). BookError when nothing was allowed."""
        now, when = {f.name: f.request for f in self.look()}, self._clock().replace(microsecond=0)
        if not requests or any(now.get(r["name"]) != r for r in requests):
            raise BookError("Nothing was signed: a chat asks for something else now. Look at it again")
        permits = [{**r, "since": when.isoformat(), "until": (when + timedelta(days=r["days"])).isoformat()} for r in requests]
        signed, _seconds = self.book.sign(KIND, "; ".join(f"{p['name']} may {spoken(p)}, until {p['until'][:16].replace('T', ' ')}" for p in permits), things={p["name"]: digest(_plain(p)) for p in permits})
        for p in permits:
            try:
                state_file.write(self.root / f"{_file(p['name'])}.{digest(_plain(p))[:8]}.permit.json", p)
                (self.root / f"{_file(p['name'])}.request.json").unlink(missing_ok=True)
            except OSError as exc:
                raise BookError(f"It is signed, but it could not be written down ({type(exc).__name__}). Ask and sign again") from exc
        return signed, [_permit(p) for p in permits]

    def end(self, name: str) -> bool:
        """You take it back, from now on. That needs no PIN: less is allowed than before. False when nothing was allowed."""
        found = False
        for path in self.root.glob(f"{_file(name)}.*.permit.json"):
            mark = path.with_name(path.name.replace(".permit.json", ".ended"))
            if not mark.exists():
                state_file.save(mark, self._clock().isoformat())
                found = True
        return found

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


def _plain(data) -> bytes:
    return json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")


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
