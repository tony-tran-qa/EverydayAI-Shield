"""Sources: where the files to look at come from. A Source has one method, `poll() -> list[FileEvent]`, and hands out only files it has
not handed out before (or that changed). FolderSource watches folders by polling; a SysmonSource (Sysmon event 15) can be added later
without touching anything else.

FolderSource is bounded on every axis: entries looked at per poll, files returned per poll, how deep it goes, how many files it
remembers. It never opens a file; it only reads directory entries.
"""
from __future__ import annotations

import os
import time
from collections import OrderedDict
from typing import Protocol

from .model import FileEvent


class Source(Protocol):
    def poll(self) -> list: ...


def default_folders(env=None) -> list:
    """The current user's Downloads folder, from the environment (nothing personal in code). A relocated Downloads folder is set in config."""
    env = os.environ if env is None else env
    home = env.get("USERPROFILE") or env.get("HOME") or ""
    return [os.path.join(home, "Downloads")] if home else []


def scan_dir(folder):
    """-> iterable of (path, is_dir, size, mtime_ns). Errors (folder gone, access denied) give nothing, never an exception."""
    try:
        with os.scandir(folder) as it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                    yield entry.path, entry.is_dir(follow_symlinks=False), st.st_size, st.st_mtime_ns
                except OSError:
                    continue
    except OSError:
        return


class FolderSource:
    def __init__(self, folders, partial=frozenset(), depth=1, max_files=200, max_entries=5000, max_age_days=14.0, settle_seconds=10.0,
                 max_remembered=5000, lister=scan_dir, clock=time.time):
        self.folders = [f for f in folders if f]
        self.partial = frozenset(partial)
        self.depth, self.max_files, self.max_entries = depth, max_files, max_entries
        self.max_age, self.settle = max_age_days * 86400.0, settle_seconds
        self.max_remembered = max_remembered
        self._lister, self._clock = lister, clock
        self._seen: OrderedDict = OrderedDict()

    def _walk(self):
        looked = 0
        todo = [(f, 0) for f in self.folders]
        while todo and looked < self.max_entries:
            folder, level = todo.pop(0)
            for path, is_dir, size, mtime_ns in self._lister(folder):
                looked += 1
                if looked > self.max_entries:
                    return
                if is_dir:
                    if level < self.depth:
                        todo.append((path, level + 1))
                    continue
                yield path, size, mtime_ns

    def poll(self) -> list:
        now = self._clock()
        fresh = []
        for path, size, mtime_ns in self._walk():
            age = now - mtime_ns / 1e9
            if age > self.max_age:
                continue
            if 0 <= age < self.settle or path.rsplit(".", 1)[-1].lower() in self.partial:
                continue                                           # still being written: not remembered, so it is picked up on a later poll
            # (a file dated in the future, for example by a download tool that copies the server's date, is not 'still being written')
            if self._seen.get(path.lower()) == (size, mtime_ns):
                continue
            fresh.append(FileEvent(path, size, mtime_ns))
        fresh.sort(key=lambda e: e.mtime_ns, reverse=True)
        fresh = fresh[: self.max_files]
        for e in fresh:
            self._seen[e.path.lower()] = (e.size, e.mtime_ns)
            self._seen.move_to_end(e.path.lower())
        while len(self._seen) > self.max_remembered:
            self._seen.popitem(last=False)
        return fresh
