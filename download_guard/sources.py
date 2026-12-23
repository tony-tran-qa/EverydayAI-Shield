"""Sources: where the files to look at come from. A Source has one method, `poll() -> list[FileEvent]`, and hands out only files it has
not handed out before (or that changed). FolderSource watches folders by polling. SysmonSource reads Sysmon event 15 (a named stream was
created: the web mark) and adds what folder polling cannot know: which program wrote the mark, and the address in it. CompositeSource
runs several sources and hands each file out once with the facts of all of them.

FolderSource is bounded on every axis: entries looked at per poll, files returned per poll, how deep it goes, how many files it
remembers. It never opens a file; it only reads directory entries.
"""
from __future__ import annotations

import os
import re
import time
import xml.etree.ElementTree as ET
from collections import OrderedDict
from typing import Protocol

from .model import FileEvent, file_name, sanitize_url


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


# ---- Sysmon event 15 (FileCreateStreamHash) -----------------------------------------------------------------------------------

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
STREAM = ":zone.identifier"
MAX_OUTPUT_CHARS = 4_000_000            # one query never reads more than this much text
_EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def parse_zone_text(text: str) -> dict:
    """The key=value lines of a Zone.Identifier stream. Anything that is not 'key=value' is ignored."""
    out = {}
    for line in str(text or "").splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip():
            out[key.strip()] = value.strip()
    return out


def parse_events(xml_text: str) -> tuple:
    """wevtutil prints one <Event> per record with no root element. -> (events, error): events is [{'id', 'data': {...}}] in order."""
    if len(xml_text) > MAX_OUTPUT_CHARS:
        return [], "the answer was larger than the limit"
    try:
        root = ET.fromstring("<Events>" + xml_text.strip() + "</Events>")
    except ET.ParseError:
        return [], "the answer could not be read"
    events = []
    for ev in root.iter(_EVENT_NS + "Event"):
        rid = ev.findtext(f"{_EVENT_NS}System/{_EVENT_NS}EventRecordID") or ""
        data = {d.get("Name"): (d.text or "") for d in ev.iter(_EVENT_NS + "Data") if d.get("Name")}
        if rid.isdigit():
            events.append({"id": int(rid), "data": data})
    return events, ""


def wevtutil_path(env=None) -> str:
    """The Windows copy by its full path, never found through PATH or the current folder, so a planted wevtutil.exe is not started."""
    root = (os.environ if env is None else env).get("SystemRoot") or "C:\\Windows"
    return root.rstrip("\\/") + "\\System32\\wevtutil.exe"


def wevtutil_argv(after_record: int, lookback_minutes: float, max_events: int) -> list:
    """The command line for one query: event 15 only, oldest first, capped. After the first poll it asks only for newer record numbers."""
    if after_record:
        window = f"EventRecordID>{int(after_record)}"
    else:
        window = f"TimeCreated[timediff(@SystemTime)<={int(lookback_minutes * 60000)}]"
    return [wevtutil_path(), "qe", SYSMON_CHANNEL, f"/q:*[System[(EventID=15) and {window}]]", f"/c:{int(max_events)}", "/rd:false", "/f:xml"]


def _inside(path: str, folders: list) -> bool:
    p = os.path.normcase(os.path.abspath(path))
    return any(p.startswith(os.path.normcase(os.path.abspath(f)).rstrip("\\/") + os.sep) for f in folders)


class SysmonSource:
    """Files whose web mark Sysmon saw being written. `runner(argv, timeout) -> (exit_code, text)` is handed in (so tests need no Windows).

    Sysmon must be installed, must log event 15 (a FileCreateStreamHash rule for Zone.Identifier in its configuration), and the account
    must be allowed to read the Sysmon log. When any of that is missing, `problem` says so in one sentence and poll() returns nothing;
    folder polling carries on unaffected. A file that is still being written is kept in a small waiting list until it settles.
    """

    def __init__(self, runner, folders=(), max_events=200, lookback_minutes=60.0, timeout=20.0, settle_seconds=10.0, max_age_days=14.0,
                 max_waiting=500, stat=os.stat, clock=time.time):
        self._run, self.folders = runner, [str(f) for f in folders if f]
        self.max_events, self.lookback, self.timeout = int(max_events), float(lookback_minutes), float(timeout)
        self.settle, self.max_age, self.max_waiting = float(settle_seconds), float(max_age_days) * 86400.0, int(max_waiting)
        self._stat, self._clock = stat, clock
        self.problem = ""
        self.last_record = 0
        self._waiting: OrderedDict = OrderedDict()           # path.lower() -> facts dict

    def problems(self) -> list:
        return [f"sysmon_source: {self.problem}"] if self.problem else []

    def _query(self) -> list:
        code, text = self._run(wevtutil_argv(self.last_record, self.lookback, self.max_events), self.timeout)
        if code is None:
            self.problem = "the Windows event log program could not be started or timed out"
            return []
        if code != 0:
            first = (text or "").strip().splitlines()[:1]
            hint = "the Sysmon log could not be read (run Shield with an account that may read it)" if "denied" in (first[0].lower() if first else "") \
                else "the Sysmon log could not be read (is Sysmon installed?)"
            self.problem = hint
            return []
        events, error = parse_events(text or "")
        if error:
            self.problem = error
            return []
        self.problem = ""
        return events

    def _fact(self, data: dict) -> tuple:
        target = data.get("TargetFilename", "")
        if not target.lower().endswith(STREAM):
            return "", {}
        path = target[: -len(STREAM)]
        zone = parse_zone_text(data.get("Contents", ""))
        facts = {"writer": file_name(data.get("Image", "")), "sysmon_writer_image": data.get("Image", "")[:260],
                 "sysmon_host_url": sanitize_url(zone.get("HostUrl", "")), "sysmon_referrer_url": sanitize_url(zone.get("ReferrerUrl", ""))}
        try:
            facts["sysmon_zone_id"] = int(zone.get("ZoneId", ""))
        except ValueError:
            facts["sysmon_zone_id"] = None
        return path, facts

    def poll(self) -> list:
        for ev in self._query():
            self.last_record = max(self.last_record, ev["id"])
            path, facts = self._fact(ev["data"])
            if not path or (self.folders and not _inside(path, self.folders)):
                continue
            self._waiting[path.lower()] = (path, facts)
            self._waiting.move_to_end(path.lower())
        while len(self._waiting) > self.max_waiting:
            self._waiting.popitem(last=False)
        now, ready = self._clock(), []
        for key in list(self._waiting):
            path, facts = self._waiting[key]
            try:
                st = self._stat(path)
            except OSError:
                del self._waiting[key]                       # gone (moved, deleted, a temporary name): nothing to look at
                continue
            age = now - st.st_mtime_ns / 1e9
            if age > self.max_age:
                del self._waiting[key]
                continue
            if 0 <= age < self.settle:
                continue                                      # still being written: kept, tried again on the next poll
            del self._waiting[key]
            event = FileEvent(path, st.st_size, st.st_mtime_ns)
            event.facts.update(facts)
            ready.append(event)
        return ready


class CompositeSource:
    """Several sources as one. A file two sources both report comes out once, with the facts of both; one that fails is skipped."""

    def __init__(self, sources, max_remembered=5000):
        self.sources, self.max_remembered = list(sources), int(max_remembered)
        self._emitted: OrderedDict = OrderedDict()

    def problems(self) -> list:
        out = []
        for s in self.sources:
            fn = getattr(s, "problems", None)
            if fn is not None:
                try:
                    out += list(fn())
                except Exception:
                    pass
        return out

    def poll(self) -> list:
        merged: OrderedDict = OrderedDict()
        for source in self.sources:
            try:
                events = source.poll()
            except Exception:
                continue
            for e in events:
                known = merged.get(e.key)
                if known is None:
                    merged[e.key] = e
                else:
                    for k, v in e.facts.items():
                        known.facts.setdefault(k, v)
        fresh = []
        for key, e in merged.items():
            if key in self._emitted:
                continue
            self._emitted[key] = True
            fresh.append(e)
        while len(self._emitted) > self.max_remembered:
            self._emitted.popitem(last=False)
        return fresh
