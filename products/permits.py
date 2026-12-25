"""Sign-And-Recognize, Shield's half: what the owner allowed each product, and which of its notes are genuine.

A product asks (request.json). The owner answers with his own signature (own_signature): the permit names the product, its hosts and its key, so none of them can be changed without his PIN.
The product then signs a note for each connection with that key. A note counts when the permit is as it was signed, the seal is right, it is recent, and the host is one of the permit's.
A note explains a connection only when Windows confirms the product as well: the process that owns the connection was started from the product's own folder, before the note was written.
"""
from __future__ import annotations

import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

import process_facts
from own_signature.book import Book, BookError, digest
from products.sign_and_recognize import HOST, NAME, default_root, seal

KIND, ANY = "products", "*"
CLOCK = 2                                             # seconds the two clocks may differ
FRESH = 3600                                          # seconds a note explains a connection of the same process
MAX_HOSTS, MAX_ASKED, READ = 50, 20, 2 * 1024 * 1024


@dataclass(frozen=True)
class Note:
    product: str
    when: float
    pid: int
    host: str
    why: str
    folder: str = ""                                  # the product's own folder, from the permit


@dataclass
class Found:
    """One product's folder."""
    name: str
    request: dict | None = None                       # what it asks for, when that is not what was signed
    permit: dict | None = None                        # only when it is as it was signed
    changed: bool = False                             # there is a permit, and it is not the one that was signed
    problem: str = ""


def good_request(data, name: str) -> str:
    """What is wrong with a request, or ""."""
    if not isinstance(data, dict) or set(data) != {"name", "hosts", "why", "folder"} or data["name"] != name or not isinstance(data["why"], str) or not isinstance(data["hosts"], list):
        return "its request cannot be read"
    if not data["hosts"] or len(data["hosts"]) > MAX_HOSTS or not all(isinstance(h, str) and (h == ANY or HOST.fullmatch(h)) for h in data["hosts"]):
        return "it names hosts that are not names of websites"
    if not isinstance(data["folder"], str) or not os.path.isabs(data["folder"]) or len(Path(data["folder"]).parts) < 4 or ".." in Path(data["folder"]).parts or not os.path.isdir(data["folder"]):
        return "its own folder is missing, or takes in too much"
    return ""


def fits(host: str, listed) -> bool:
    host = (host or "").lower().rstrip(".")
    return any(one == ANY or host == one or host.endswith("." + one) for one in listed)


class Permits:
    def __init__(self, root=None, book=None, clock=time.time):
        self.root, self._clock = Path(root) if root else default_root(), clock
        self.unreadable = 0                           # lines that notes() found and that are no note at all: a scrap of one. They explain nothing and prove nothing
        self.book = book or Book(self.root.parent / "signatures")

    def look(self) -> list:
        """[Found], one for each product. OSError or BookError when it cannot be told."""
        if not self.root.is_dir():
            return []
        signed, out = self.book.things_for(KIND), []
        for folder in sorted(p for p in self.root.iterdir() if p.is_dir() and NAME.fullmatch(p.name)):
            one, asked, permit = Found(folder.name), _read(folder / "request.json"), _read(folder / "permit.json")
            if permit is not None:
                right = signed.get(folder.name) == digest(_plain(permit))
                one.permit, one.changed = (permit if right else None), not right
            if asked is not None:
                one.problem = good_request(asked, folder.name)
                if not one.problem and (one.permit is None or {k: one.permit[k] for k in asked} != asked):
                    one.request = asked
            out.append(one)
        return out

    def allow(self, requests: list) -> object:
        """The owner says yes to these requests, as they were shown to him: one PIN for all. Each product gets a new key. -> Signed. BookError when nothing was allowed."""
        now = {f.name: f.request for f in self.look()}
        if not requests or any(now.get(r["name"]) != r for r in requests):
            raise BookError("Nothing was signed: a product asks for something else now. Look at it again")
        keys = {r["name"]: secrets.token_hex(32) for r in requests}
        permits = {r["name"]: {**r, "key": digest(keys[r["name"]].encode("ascii"))} for r in requests}
        text = "; ".join(f"{r['name']} may connect to {'any website, and names each one' if ANY in r['hosts'] else ', '.join(r['hosts'])}" for r in requests)
        signed, _seconds = self.book.sign(KIND, text, things={**{n: digest(_plain(p)) for n, p in permits.items()}})
        for name, permit in permits.items():
            _write(self.root / name / "key", keys[name])
            _write(self.root / name / "permit.json", json.dumps(permit, indent=1, ensure_ascii=False))
        return signed

    def notes(self) -> tuple:
        """-> ([genuine notes of the last hour], how many lines were not genuine)"""
        good, bad, now, self.unreadable = [], 0, self._clock(), 0
        for one in self.look():
            if one.permit is None:
                continue
            folder = self.root / one.name
            try:
                key = (folder / "key").read_text(encoding="ascii").strip()
            except (OSError, ValueError):
                key = ""
            if not hmac.compare_digest(digest(key.encode("ascii")), one.permit["key"]):
                bad += 1                              # another key than the one that was signed: none of its notes counts
                continue
            for day in {time.strftime("%Y-%m-%d", time.localtime(t)) for t in (now, now - FRESH)}:
                for line in _tail(folder / f"notes-{day}.jsonl"):
                    try:
                        row = json.loads(line)
                    except (ValueError, RecursionError):
                        self.unreadable += 1
                        continue
                    try:
                        said = json.loads(row["said"])
                        if not hmac.compare_digest(seal(key, row["said"]), row["seal"]) or said["product"] != one.name or not HOST.fullmatch(said["host"]) or not fits(said["host"], one.permit["hosts"]):
                            raise ValueError
                        if 0 <= now - said["when"] + 5 <= FRESH + 5:
                            good.append(Note(one.name, float(said["when"]), int(said["pid"]), said["host"], str(said["why"]), one.permit["folder"]))
                    except (ValueError, KeyError, TypeError, AttributeError):
                        bad += 1
        return good, bad


def explains(notes, pid, names, address="", resolve=lambda _host: ()):
    """The newest genuine note of this process about a host with one of these names, or, when no name fits, about one that has this address now. None when there is none."""
    mine = sorted((n for n in notes if str(n.pid) == str(pid)), key=lambda n: -n.when)
    by_name = next((n for n in mine if any(fits(name, [n.host]) for name in names)), None)
    if by_name or not address:
        return by_name
    hosts = list(dict.fromkeys(n.host for n in mine))[:MAX_ASKED]
    return next((n for host in hosts if address in resolve(host) for n in mine if n.host == host), None)


def confirmed(note, facts) -> bool:
    """Does Windows say that this process is the product, and that it was running when the note was written? `facts`: process_facts.facts(pid)."""
    return facts is not None and note.when >= facts.since - CLOCK and process_facts.belongs_to(facts, note.folder)


def _plain(permit: dict) -> bytes:
    return json.dumps(permit, sort_keys=True, ensure_ascii=False).encode("utf-8")


def _read(path: Path):
    """The file as data; None when there is none; False when it cannot be read."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError):
        return False


def _tail(path: Path) -> list:
    try:
        with open(path, "rb") as fh:
            size = fh.seek(0, os.SEEK_END)
            fh.seek(max(0, size - READ))
            lines = fh.read().split(b"\n")
    except OSError:
        return []
    return [x for x in lines[1 if size > READ else 0:] if x.strip()]


def _write(path: Path, text: str):
    try:
        new = path.with_name(path.name + ".new")
        new.write_text(text, encoding="utf-8")
        os.replace(new, path)
    except OSError as exc:
        raise BookError(f"It is signed, but {path.name} could not be written ({type(exc).__name__}). Try again") from exc
