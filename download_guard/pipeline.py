"""The pipeline: Source -> Enrichers -> Detectors -> Responder -> Store. It owns no policy and no I/O of its own; every part is handed in,
so each can be tested alone and replaced alone (a SQLite store, a Sysmon source, an engine detector).

Failure rules: an enricher or detector that raises is recorded as an error on that file and the rest carry on; a store that cannot write
is counted and reported, and the scan still returns its verdicts. Nothing here can stop a scan.
"""
from __future__ import annotations

import os
from collections import OrderedDict
from datetime import datetime

from .model import Verdict, rank


class Pipeline:
    def __init__(self, source, enrichers, detectors, responder, store, clock=datetime.now, stat=os.stat, max_waiting=1000):
        self.source, self.enrichers, self.detectors = source, list(enrichers), list(detectors)
        self.responder, self.store, self._clock = responder, store, clock
        self._recorded = None
        self.store_errors = 0
        self._stat, self.max_waiting = stat, int(max_waiting)
        self._waiting: OrderedDict = OrderedDict()         # file key -> (verdict so far, the engines that had no time for it)
        self.dropped = 0                                    # files that left a full waiting list without a scan

    @property
    def waiting(self) -> int:
        """How many files still wait for a scan engine."""
        return len(self._waiting)

    def _same_file(self, event) -> bool:
        try:
            now = self._stat(event.path)
        except OSError:
            return False
        return (now.st_size, now.st_mtime_ns) == (event.size, event.mtime_ns)

    def _known(self) -> set:
        if self._recorded is None:
            try:
                self._recorded = set(self.store.keys())
            except Exception:
                self._recorded = set()
        return self._recorded

    def run_once(self) -> list:
        """One poll. Returns a Verdict for every new file (clean ones too, so the caller can count them); flagged ones are stored once."""
        events = list(self.source.poll())
        # Stage by stage: each enricher gets begin() and then every file before the next enricher starts, so an enricher that works in a
        # batch (the signature check) sees the facts the earlier ones wrote (web mark, real type).
        for enricher in self.enrichers:
            name = type(enricher).__name__
            try:
                enricher.begin(events)
            except Exception as exc:
                for e in events:
                    e.facts.setdefault("errors", []).append(f"{name}.begin: {type(exc).__name__}")
            for event in events:
                try:
                    enricher.enrich(event)
                except Exception as exc:
                    event.facts.setdefault("errors", []).append(f"{name}: {type(exc).__name__}")
        # Files an engine had no time for come first, so the newest downloads cannot push the older ones back for ever.
        again = [(v, engines) for v, engines in self._waiting.values() if self._same_file(v.event)]
        self._waiting.clear()
        for detector in self.detectors:
            begin = getattr(detector, "begin", None)          # optional hook: an engine resets its per-poll budget here
            if begin is not None:
                try:
                    begin([v.event for v, _e in again] + events)
                except Exception:
                    pass
        for verdict, engines in again:
            before = len(verdict.findings)
            self._inspect(verdict, engines)
            if len(verdict.findings) > before and rank(verdict.severity) > 0:
                self._record(verdict)                         # one more record for the same file, now with everything known about it
        verdicts = []
        for event in events:
            verdict = Verdict(event, errors=list(event.facts.get("errors", [])))
            self._inspect(verdict, self.detectors)
            if rank(verdict.severity) > 0 and event.key not in self._known():
                self._record(verdict)
            verdicts.append(verdict)
        while len(self._waiting) > self.max_waiting:
            self._waiting.popitem(last=False)
            self.dropped += 1
        return verdicts

    def _inspect(self, verdict, detectors) -> None:
        event, late = verdict.event, []
        for detector in detectors:
            try:
                verdict.findings.extend(detector.inspect(event))
            except Exception as exc:
                verdict.errors.append(f"{type(detector).__name__}: {type(exc).__name__}")
            if any(e is event for e in getattr(detector, "postponed", ())):
                late.append(detector)
        if late:
            self._waiting[event.key] = (verdict, late)

    def _record(self, verdict: Verdict) -> None:
        try:
            verdict.actions = [str(line) for line in (self.responder.respond(verdict) or [])]
        except Exception as exc:                        # a responder that fails must not stop the finding from being recorded
            verdict.actions = [f"responder failed: {type(exc).__name__}"]
        try:
            self.store.append(verdict.to_record(self._clock().isoformat(timespec="seconds")))
            self._known().add(verdict.event.key)
        except Exception:
            self.store_errors += 1
