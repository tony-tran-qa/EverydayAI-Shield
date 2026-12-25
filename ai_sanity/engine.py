"""The engine: read records, run every active signature, apply the local allowlist, hand the result to a sink.

Read-only over the data, bounded by the source's caps, no process started, no network. A signature that cannot be judged says
so (state "no_input" or rows skipped for a missing field); "no finding" is never reported for something that was not looked at.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from . import AI_SANITY_VERSION, RECORD_CONTRACT, SIGNATURE_SCHEMA
from .allowlist import Allowlist
from .memory import SHARED
from .rules import Finding, build_rule
from .sinks import FindingSink
from .sources import RecordSource

SAMPLE_QUARANTINE = 10


@dataclass
class Outcome:
    signature_id: str
    state: str            # ok | no_input | not_run
    considered: int = 0
    skipped: int = 0
    hits: int = 0
    note: str = ""        # why a signature was not run when the reason is a missing setting (never row content)


@dataclass
class RunResult:
    started: str = ""
    rows_read: int = 0
    quarantined: int = 0
    quarantine_sample: list = field(default_factory=list)
    source_problem: str = ""
    capped: bool = False
    files_read: int = 0
    findings: list = field(default_factory=list)
    suppressed: list = field(default_factory=list)
    outcomes: list = field(default_factory=list)
    load_problems: list = field(default_factory=list)
    integrity: list = field(default_factory=list)
    allowlist_problems: list = field(default_factory=list)

    @property
    def healthy(self) -> bool:
        """True only when everything that should have been looked at was: no store problem, rules intact, and every active rule had input."""
        return (not self.source_problem and not self.integrity and not self.load_problems
                and all(o.state != "no_input" for o in self.outcomes))

    def summary(self) -> dict:
        return {"engine": AI_SANITY_VERSION, "record_contract": RECORD_CONTRACT, "signature_schema": SIGNATURE_SCHEMA,
                "started": self.started, "rows_read": self.rows_read, "files_read": self.files_read,
                "quarantined": self.quarantined, "quarantine_sample": self.quarantine_sample, "capped": self.capped,
                "source_problem": self.source_problem, "healthy": self.healthy, "integrity": self.integrity,
                "load_problems": self.load_problems, "allowlist_problems": self.allowlist_problems,
                "outcomes": [asdict(o) for o in self.outcomes],
                "findings": [f.as_dict() for f in self.findings], "suppressed": [f.as_dict() for f in self.suppressed]}


class Engine:
    def __init__(self, signatures, allowlist: Allowlist | None = None, integrity=(), load_problems=(), context: dict | None = None):
        self.signatures = list(signatures)
        self.context = dict(context or {})        # run-time settings for rules that need them, e.g. {"protected_roots": [...]}
        self.allowlist = allowlist or Allowlist()
        self.integrity = list(integrity)
        self.load_problems = list(load_problems)

    @classmethod
    def from_loaded(cls, loaded, allowlist: Allowlist | None = None, context: dict | None = None) -> "Engine":
        return cls(loaded.signatures, allowlist, loaded.integrity, loaded.problems, context)

    def run(self, source: RecordSource, sink: FindingSink | None = None, now: datetime | None = None) -> RunResult:
        result = RunResult(started=(now or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
                           integrity=list(self.integrity), load_problems=list(self.load_problems),
                           allowlist_problems=list(self.allowlist.problems))
        SHARED.new_run()
        records = source.records()
        result.rows_read, result.source_problem, result.capped = len(records), source.problem, source.capped
        result.files_read, result.quarantined = source.files_read, len(source.quarantined)
        result.quarantine_sample = [asdict(q) for q in source.quarantined[:SAMPLE_QUARANTINE]]
        present = {r.source for r in records}
        by_ref = {(r.file, r.line): r for r in records}
        for sig in self.signatures:
            if sig.status != "active":
                result.outcomes.append(Outcome(sig.id, "not_run"))
                continue
            rule = build_rule(sig, self.context)
            why = rule.not_runnable()
            if why:
                result.outcomes.append(Outcome(sig.id, "not_run", note=why))
                continue
            if not present.intersection(sig.inputs):
                result.outcomes.append(Outcome(sig.id, "no_input"))
                continue
            ran = rule.evaluate(records)
            outcome = Outcome(sig.id, "ok", ran.considered, ran.skipped, len(ran.findings))
            result.outcomes.append(outcome)
            for f in ran.findings:
                rows = [by_ref[(ref["file"], ref["line"])] for ref in f.refs if (ref["file"], ref["line"]) in by_ref]
                reason = self.allowlist.reason_for(sig.id, rows)
                if reason:
                    result.suppressed.append(Finding(f.signature_id, f.title, f.severity, f.confidence, f.message, f.refs, reason))
                else:
                    result.findings.append(f)
        if sink is not None:
            sink.write_run(result.summary())
        return result
