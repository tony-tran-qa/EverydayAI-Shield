"""Which changes since the starting point does your git history explain?

git keeps a fingerprint (hash) of every file in every commit. When a file is now, byte for byte, what your last commit or the version on GitHub holds, then that change is known: it is in
your history, with its date and its message. That is a comparison and no guess. What is left is what nobody has written down yet, and that is worth a look.

A settings file (.json) often holds your own values next to what is in git, so it is never the same as a commit. There every changed setting is compared by itself, and only the
settings that no commit holds are named.

It answers "what is this content", not "who typed it". Line ends do not count, because git on Windows changes them when it puts a file in the folder.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

HASH = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
MAX_GONE = 200                                       # git is asked once for each file that is gone
MAX_SETTINGS = 1024 * 1024


@dataclass(frozen=True)
class Known:
    commit: str
    pushed: bool

    def __str__(self):
        return f"as in {'what you pushed, commit' if self.pushed else 'your commit'} {self.commit[:7]}" + ("" if self.pushed else " (not pushed yet)")


def fingerprints(data: bytes, length: int) -> set:
    """What git calls this content, as it is and with the line ends git stores."""
    kind = hashlib.sha256 if length == 64 else hashlib.sha1                             # git's own names for content, not a protection
    return {kind(b"blob %d\0" % len(d) + d).hexdigest() for d in (data, data.replace(b"\r\n", b"\n"))}


def _once(pairs):
    if len({k for k, _v in pairs}) != len(pairs):
        raise ValueError("a name is there twice")       # a program could read the other one
    return dict(pairs)


def _flat(text: str) -> dict:
    """{("checks", "x", "enabled"): the value as JSON}. A list is one value. ValueError when it is not a settings file."""
    if "\ufffd" in text:
        raise ValueError("not plain text")
    data = json.loads(text, object_pairs_hook=_once)
    if not isinstance(data, dict):
        raise ValueError("not a list of settings")
    out, todo = {}, [((), data)]
    while todo:
        name, value = todo.pop()
        if isinstance(value, dict) and value:
            todo += [((*name, k), v) for k, v in value.items()]
        else:
            out[name] = json.dumps(value, sort_keys=True)
    return out


def settings_left(before: str, now: str, held: str):
    """The names of the changed settings that are not as in the commit; [] when all are; None when this cannot be told."""
    try:
        a, b, h = _flat(before), _flat(now), _flat(held)
    except (ValueError, RecursionError):
        return None
    changed = {k for k in a.keys() | b.keys() if a.get(k) != b.get(k)}
    return sorted(".".join(k) for k in changed if b.get(k) != h.get(k)) if changed else None


class Repo:
    """One git folder: the files of the last commit and of the version that was pushed."""

    def __init__(self, ask, folder: Path):
        self._ask, self.folder = ask, folder
        self.head, self.pushed = self._commit("HEAD"), self._commit("@{upstream}")
        self._trees = [(c, c == self.pushed, self._tree(c)) for c in dict.fromkeys((self.pushed, self.head)) if c]      # pushed first: it says more

    def _commit(self, name) -> str:
        said = (self._ask(self.folder, "rev-parse", "--verify", "--quiet", name + "^{commit}") or "").strip()
        return said if HASH.fullmatch(said) else ""

    def _tree(self, commit) -> dict:
        out = {}
        for line in (self._ask(self.folder, "ls-tree", "-r", "-z", commit) or "").split("\0"):
            facts, _, path = line.partition("\t")
            parts = facts.split()
            if len(parts) == 3 and parts[1] == "blob":
                out[path] = parts[2]
        return out

    def holds(self, path: str, data: bytes):
        for commit, pushed, tree in self._trees:
            if path in tree and tree[path] in fingerprints(data, len(tree[path])):
                return Known(commit, pushed)
        return None

    def settings(self, path: str, before: bytes, now: bytes):
        """(Known, [settings that this commit does not hold]) of the commit that explains the most, or None."""
        if not path.lower().endswith(".json") or max(len(before), len(now)) > MAX_SETTINGS:
            return None
        best = None
        for commit, pushed, tree in self._trees:
            held = self._ask(self.folder, "cat-file", "blob", tree[path]) if path in tree else None
            left = settings_left(before.decode("utf-8", "replace"), now.decode("utf-8", "replace"), held) if held else None
            if left is not None and (best is None or len(left) < len(best[1])):
                best = Known(commit, pushed), left
        return best

    def took_out(self, path: str):
        """The commit that took this file out, when the last commit does not have it any more."""
        if not self.head or any(commit == self.head and path in tree for commit, _p, tree in self._trees):
            return None
        said = (self._ask(self.folder, "log", "-1", "--diff-filter=D", "--format=%H", self.head, "--", f":(literal){path}") or "").strip()
        if not HASH.fullmatch(said):
            return None
        pushed = bool(self.pushed) and self._ask(self.folder, "merge-base", "--is-ancestor", said, self.pushed) is not None
        return Known(said, pushed)


def explain(folder, changes, read, ask) -> tuple:
    """-> ({path: Known} for the changes that the git history explains, {path: (Known, [settings that are left])} for settings files). `read(sha)`: the kept content, OSError or UndoError when it is not there. `ask(repo, *args)`: git's answer or None."""
    from undo.store import UndoError
    folder, repos, out, parts_of, gone = Path(folder), {}, {}, {}, 0
    for c in changes:
        parts = c.path.split("/")
        place = next(("/".join(parts[:n]) for n in range(len(parts) - 1, -1, -1) if (folder.joinpath(*parts[:n]) / ".git").exists()), None)
        if place is None:
            continue
        try:
            if place not in repos:
                repos[place] = Repo(ask, folder / place if place else folder)
            inner = c.path[len(place) + 1:] if place else c.path
            if c.new is None:
                gone += 1
                known = repos[place].took_out(inner) if gone <= MAX_GONE else None
            else:
                known = repos[place].holds(inner, read(c.new.sha)) if c.new.sha else None
                if known is None and c.new.sha and c.old and c.old.sha and (some := repos[place].settings(inner, read(c.old.sha), read(c.new.sha))):
                    parts_of[c.path] = some
        except (OSError, UndoError):
            continue                                 # no answer explains nothing
        if known:
            out[c.path] = known
    return out, parts_of
