"""The pipeline: Source -> Enrichers -> Detectors -> Responder -> Store. It owns no policy and no I/O of its own; every part is handed in,
so each can be tested alone and replaced alone (a SQLite store, a Sysmon source, an engine detector).

Failure rules: an enricher or detector that raises is recorded as an error on that file and the rest carry on; a store that cannot write
is counted and reported, and the scan still returns its verdicts. Nothing here can stop a scan.
"""
from __future__ import annotations

from datetime import datetime

from .model import Verdict, rank


class Pipeline:
    def __init__(self, source, enrichers, detectors, responder, store, clock=datetime.now):
        self.source, self.enrichers, self.detectors = source, list(enrichers), list(detectors)
        self.responder, self.store, self._clock = responder, store, clock
        self._recorded = None
        self.store_errors = 0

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
        for detector in self.detectors:
            begin = getattr(detector, "begin", None)          # optional hook: an engine resets its per-poll budget here
            if begin is not None:
                try:
                    begin(events)
                except Exception:
                    pass
        verdicts = []
        for event in events:
            verdict = Verdict(event, errors=list(event.facts.get("errors", [])))
            for detector in self.detectors:
                try:
                    verdict.findings.extend(detector.inspect(event))
                except Exception as exc:
                    verdict.errors.append(f"{type(detector).__name__}: {type(exc).__name__}")
            if rank(verdict.severity) > 0 and event.key not in self._known():
                self._record(verdict)
            verdicts.append(verdict)
        return verdicts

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
