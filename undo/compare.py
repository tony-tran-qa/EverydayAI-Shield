"""What changed between the starting point and now, as text for the owner."""
from __future__ import annotations

import difflib
from dataclasses import dataclass

from undo.store import NO_CONTENT, Kept, Snapshot, Store, UndoError

TEXT_LIMIT, LINE_LIMIT = 1024 * 1024, 3000
WORDS = {"new": "new", "changed": "changed", "gone": "gone"}


@dataclass(frozen=True)
class Change:
    path: str
    kind: str                       # new, changed, gone
    old: Kept | None
    new: Kept | None
    moved: str = ""                 # the other name, when the same content is there under one


def changes(start: Snapshot, now: Snapshot) -> list:
    out = [(p, "new" if p not in start.files else "changed", start.files.get(p), k) for p, k in now.files.items() if not k.same(start.files.get(p))]
    out += [(p, "gone", k, None) for p, k in start.files.items() if p not in now.files]
    came, went = {}, {}
    for path, kind, old, new in out:
        if kind == "new" and new.sha:
            came.setdefault(new.sha, []).append(path)
        if kind == "gone" and old.sha:
            went.setdefault(old.sha, []).append(path)
    pair = {}
    for sha in came.keys() & went.keys():
        if len(came[sha]) == len(went[sha]) == 1:
            pair[came[sha][0]], pair[went[sha][0]] = went[sha][0], came[sha][0]
    return sorted((Change(p, kind, old, new, pair.get(p, "")) for p, kind, old, new in out), key=lambda c: c.path.lower())


def why_not(change: Change) -> str:
    """Why it cannot be put back; empty when it can."""
    for kept in (change.old, change.new):
        if kept is not None and not kept.sha:
            return f"Shield did not keep this file: {NO_CONTENT.get(kept.why, 'its content was not kept')}. It only sees that it changed."
    return ""


def _text(store: Store, kept: Kept | None):
    """The lines, or None when it is no text or too long to compare here."""
    if kept is None:
        return []
    if kept.size > TEXT_LIMIT:
        return None
    data = store.get(kept.sha)
    if b"\0" in data[:8000]:
        return None
    return data.decode("utf-8-sig", "replace").splitlines()


def difference(store: Store, change: Change) -> str:
    """The changed lines: - before, + now."""
    if why_not(change):
        return "The content was not kept, so it cannot be shown."
    if change.moved:
        return f"The same content is there as {change.moved}." if change.kind == "gone" else f"The same content was {change.moved} before."
    try:
        old, new = _text(store, change.old), _text(store, change.new)
    except UndoError as exc:
        return str(exc)
    if old is None or new is None:
        return f"No text, or too long to compare here. Before: {change.old.size if change.old else 0} bytes. Now: {change.new.size if change.new else 0} bytes."
    if len(old) + len(new) > 40000:                                       # comparing takes too long
        return f"Too long to compare here: {len(old)} lines before, {len(new)} now."
    lines = list(difflib.unified_diff(old, new, lineterm="", n=2))[2:]
    if not lines:
        return "Only the line ends, or the bytes a text file does not show, are different." if change.kind == "changed" else "The file is empty."
    return "\n".join(lines[:LINE_LIMIT]) + (f"\n... and {len(lines) - LINE_LIMIT} more lines" if len(lines) > LINE_LIMIT else "")


class History:
    """The snapshots of a folder, newest first, each read once and only when it is needed. The newest `limit` ones."""

    def __init__(self, store: Store, folder, limit: int = 200):
        self._store, self._folder, self._left, self._read = store, folder, store.names(folder)[-limit:], []

    def __iter__(self):
        at = 0
        while True:
            while at >= len(self._read) and self._left:
                try:
                    self._read.append(self._store.load(self._folder, self._left.pop()))
                except UndoError:
                    continue
            if at >= len(self._read):
                return
            yield self._read[at]
            at += 1


def seen_between(history, change: Change) -> tuple:
    """-> (last look without it, first look with it) as datetimes, None when not known. Looks backwards, so the newest change counts."""
    after = None
    for snap in history:
        there = snap.files.get(change.path)
        if (there is None and change.new is None) or (there is not None and there.same(change.new)):
            after = snap.when
        else:
            return snap.when, after
    return None, after


def versions(store: Store, folder, path: str) -> list:
    """[(first seen, Kept or None)] of one file, oldest first."""
    out = []
    for snap in reversed(list(History(store, folder, 10 ** 6))):
        kept = snap.files.get(path)
        if not out and kept is None:
            continue
        if not out or not (kept is None and out[-1][1] is None or kept is not None and kept.same(out[-1][1])):
            out.append((snap.when, kept))
    return out
