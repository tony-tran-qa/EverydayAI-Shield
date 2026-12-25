"""Which changes since the starting point does your git history explain?

git keeps a fingerprint (hash) of every file in every commit. When a file is now, byte for byte, what your last commit or the version on GitHub holds, then that change is known: it is in
your history, with its date and its message. That is a comparison and no guess. What is left is what nobody has written down yet, and that is worth a look.

It answers "what is this content", not "who typed it". Line ends do not count, because git on Windows changes them when it puts a file in the folder.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

HASH = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
MAX_GONE = 200                                       # git is asked once for each file that is gone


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

    def took_out(self, path: str):
        """The commit that took this file out, when the last commit does not have it any more."""
        if not self.head or any(commit == self.head and path in tree for commit, _p, tree in self._trees):
            return None
        said = (self._ask(self.folder, "log", "-1", "--diff-filter=D", "--format=%H", self.head, "--", f":(literal){path}") or "").strip()
        if not HASH.fullmatch(said):
            return None
        pushed = bool(self.pushed) and self._ask(self.folder, "merge-base", "--is-ancestor", said, self.pushed) is not None
        return Known(said, pushed)


def explain(folder, changes, read, ask) -> dict:
    """{path: Known} for the changes that the git history explains. `read(sha)`: the kept content, OSError or UndoError when it is not there. `ask(repo, *args)`: git's answer or None."""
    from undo.store import UndoError
    folder, repos, out, gone = Path(folder), {}, {}, 0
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
        except (OSError, UndoError):
            continue                                 # no answer explains nothing
        if known:
            out[c.path] = known
    return out
