"""Are the small files in which Shield keeps what you decided still as Shield left them?

What you accepted, acknowledged and switched stands in small files (state_file.py, config.json, config.local.json). A program that runs as you could write in them, and turn a warning off that way. Shield
writes each of them through one function. So the running Shield knows what it wrote, and any other change was made by something else: another program, or you with an editor.

    start(journal, settings)   the app calls it once. Without it nothing is watched (tests, programs on the command line)
    writing(path, data)        around each write of Shield's own (state_file.py)
    look()                     [Change]: what something else changed
    settle(path)               you know about it: as it is now, it is right
    put_back(path)             as Shield left it

What the running Shield remembers is in memory, where no file can change it. Across a restart the journal keeps the SHA-256 of each file, and for the settings files the names of the settings with a short
hash of each value, so that the card can say what was changed.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

KEEP = 2 * 1024 * 1024                    # bytes: a larger file is only compared, and cannot be put back
SHOWN, DEEP, SEP = 12, 5, " > "
_lock = threading.RLock()
_state: dict = {"journal": None, "settings": ()}
_kept: dict = {}                          # {path: Kept} as Shield left it
_changes: dict = {}                       # {path: Change} until the owner settles it


@dataclass(frozen=True)
class Kept:
    sha: str
    data: bytes | None = None             # None when it is too large, or known only from the journal
    names: dict | None = None             # flat(...) of it


@dataclass(frozen=True)
class Change:
    path: str
    when: str                             # the file's own time
    running: bool                         # was Shield running? If not, it is only known that the file is different now
    what: tuple                           # names of what was added, taken out or changed
    mine: Kept                            # as Shield left it last
    found: str                            # SHA-256 of what something else wrote

    @property
    def only_new_checks(self) -> bool:
        """A settings file got settings of checks that it did not have before, and nothing else: that is what an update of Shield does, and it switches nothing off."""
        return bool(self.what) and self.path in _state["settings"] and all(w.startswith("added: checks" + SEP) and w.count(SEP) == 1 for w in self.what)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read(path):
    try:
        return Path(path).read_bytes()
    except OSError:
        return None


def _keep(data: bytes) -> Kept:
    return Kept(_sha(data), data, flat(data)) if len(data) <= KEEP else Kept(_sha(data))


def _name(path) -> str:
    return os.path.abspath(str(path))


# ---- what the app and state_file.py call

def start(journal, settings=()):
    """Watch every file that Shield wrote before (the journal) and the settings files. One that is different from what the journal says was changed while Shield was not running."""
    with _lock:
        _kept.clear(), _changes.clear()
        _state.update(journal=Path(journal), settings=tuple(map(_name, settings)))
        told = _journal()
        for path in dict.fromkeys([*told, *_state["settings"]]):
            data = _read(path)
            if data is None:
                continue
            if path in told and _sha(data) not in told[path][0]:
                _kept[path] = Kept(told[path][0][0], None, told[path][1])
                _notice(path, data, False)
            _kept[path] = _keep(data)
        _write_journal()


def stop():
    with _lock:
        _state.update(journal=None, settings=())
        _kept.clear(), _changes.clear()


def watching() -> int:
    """How many files are watched; 0 when nothing is."""
    return len(_kept)


@contextlib.contextmanager
def writing(path, data: bytes):
    """Around the moment in which Shield puts its own file in place. A change that something else made before is not lost by that."""
    if _state["journal"] is None:
        yield
        return
    with _lock:
        path = _name(path)
        _compare(path)
        before = _kept.get(path)
        _kept[path] = _keep(data)
        _write_journal({path: before.sha} if before else {})
        try:
            yield
        except BaseException:
            _kept.pop(path) if before is None else _kept.update({path: before})
            raise


def look() -> list:
    with _lock:
        for path in list(_kept):
            _compare(path)
        return list(_changes.values())


def settle(path: str, found: str) -> bool:
    """The owner knows about this change: `found` is what he was shown. False when there is nothing to settle. ValueError when something else changed the file again since then."""
    with _lock:
        _compare(path)
        change = _changes.get(path)
        if change is None:
            return False
        if change.found != found:
            raise ValueError("it was changed again")
        _changes.pop(path)
        _write_journal()
        return True


def can_put_back(change: Change) -> bool:
    """Only as long as nobody, Shield included, wrote in it since."""
    data = _read(change.path)
    return change.mine.data is not None and data is not None and _sha(data) == change.found


def put_back(path: str, found: str):
    """OSError when it cannot be written. ValueError when it was written again since then."""
    with _lock:
        change = _changes.get(path)
        if change is None or change.found != found or not can_put_back(change):
            raise ValueError("it cannot be put back")
        new = Path(path + ".back")
        new.write_bytes(change.mine.data)
        os.replace(new, path)
        _kept[path] = change.mine                         # the journal names it already: a change that is not settled is never written there
        _changes.pop(path)


# ---- what is different

def flat(data: bytes) -> dict | None:
    """{name of a value: yes, no, a number, or a short hash of it; for a list the short hash of each item}. None when it is not JSON."""
    def short(value) -> str:
        return "#" + _sha(json.dumps(value, sort_keys=True).encode("utf-8"))[:10]

    def walk(value, at, deep):
        if isinstance(value, dict) and deep and value:
            for k, v in value.items():
                walk(v, [*at, str(k)], deep - 1)
        elif at or value != {}:
            out[SEP.join(at) or "the whole file"] = value if isinstance(value, (bool, int, float)) else [short(x) for x in value] if isinstance(value, list) else short(value)
    out: dict = {}
    try:
        walk(json.loads(data), [], DEEP)
    except (ValueError, TypeError, RecursionError):
        return None
    return out


def differences(before: dict | None, after: dict | None) -> list:
    """The names of what was added, taken out or changed. A value can be private, so only yes, no and numbers are shown."""
    if before is None or after is None:
        return []

    def missing(some, others) -> list:
        """What is in `some` and not in `others`: the name of a whole block and not of each part of it."""
        found = []
        for name in (n for n in some if n not in others and not any(o.startswith(n + SEP) for o in others)):
            parts = name.split(SEP)
            tops = (SEP.join(parts[:k]) for k in range(1, len(parts)))
            found.append(next((t for t in tops if not any(o == t or o.startswith(t + SEP) for o in others)), name))
        return list(dict.fromkeys(found))
    out = [f"added: {n}" for n in missing(after, before)] + [f"taken out: {n}" for n in missing(before, after)]
    for n in (n for n in before if n in after and (before[n] != after[n] or type(before[n]) is not type(after[n]))):
        a, b = before[n], after[n]
        if isinstance(a, list) and isinstance(b, list):
            out.append(f"changed: {n}: {sum(x not in a for x in b)} added, {sum(x not in b for x in a)} taken out")
        else:
            out.append(f"changed: {n}" + (f": {json.dumps(a)} -> {json.dumps(b)}" if not isinstance(a, (str, list)) and not isinstance(b, (str, list)) else ""))
    return [x[:200] for x in out[:SHOWN]] + ([f"... and {len(out) - SHOWN} more"] if len(out) > SHOWN else [])


def _compare(path: str):
    data = _read(path)
    if path in _kept and data is not None and _sha(data) != _kept[path].sha:
        _notice(path, data, True)
        _kept[path] = _keep(data)                     # said once; it stays in _changes until the owner settles it


def _notice(path: str, data: bytes, running: bool):
    mine = _changes[path].mine if path in _changes else _kept[path]
    _changes[path] = Change(path, _time(path), running, tuple(differences(mine.names, flat(data))), mine, _sha(data))


def _time(path: str) -> str:
    try:
        return f"{datetime.fromtimestamp(os.stat(path).st_mtime):%Y-%m-%d %H:%M:%S}"
    except (OSError, OverflowError, ValueError):
        return "no readable time"


# ---- the journal

def _journal() -> dict:
    """{path: ([SHA-256, the one before it], names or None)}"""
    try:
        return {str(p): ([str(x) for x in row["sha"]], row.get("names")) for p, row in json.loads(_state["journal"].read_text(encoding="utf-8")).items() if row["sha"]}
    except (OSError, ValueError, AttributeError, KeyError, TypeError):
        return {}


def _write_journal(also: dict | None = None):
    """`also`: what a file was before the write that comes now, so a PC that stops in between is no false alarm. A change that is not settled yet is noticed again after a restart."""
    rows = {}
    for path, kept in _kept.items():
        kept, more = (_changes[path].mine, []) if path in _changes else (kept, [also[path]] if also and path in also else [])
        rows[path] = {"sha": [kept.sha, *more], **({"names": kept.names} if path in _state["settings"] else {})}
    journal = _state["journal"]
    new = journal.with_name(journal.name + ".new")
    try:
        journal.parent.mkdir(parents=True, exist_ok=True)
        new.write_text(json.dumps(rows, indent=1), encoding="utf-8")
        os.replace(new, journal)
    except OSError:
        pass                                          # the next write tries again; while Shield runs, its memory counts and not this file
