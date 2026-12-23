"""Rule classes: how a signature's params turn into findings. A new kind of rule is a new class registered in RULE_TYPES; no
other file changes.

Matching is on normalized command text (normalize.py) unless params.match_on is "raw" or "both" (a hit on either counts). Findings point at rows (file, line,
record id); they never copy the command text.
"""
from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field

from .normalize import normalize
from .records import Record
from .signatures import Signature

MAX_REFS = 20            # row references kept on one finding
MAX_MATCH_TEXT = 8000
MATCH_ON = ("normalized", "raw", "both")

# Macros a pattern may use. {CMD} = "a program name starts here": the very start of the command (optionally behind a path), after ; & | or a new
# line, after cmd /c, powershell -c / -command, or after start / Start-Process / sudo / exec / npx and the like (optionally behind a path). A program
# name that only appears inside an argument, a quoted string or a pasted script is NOT at command position, so a command that merely MENTIONS a
# tool is not matched as if it ran the tool. Written once here so signatures stay short and every signature means the same thing by it.
_PATH = r"(?:[^\s;&|]*[\\/])?"
PATTERN_MACROS = {
    "{CMD}": r"(?:^(?:(?:[a-z]:|[~./%$])[^;&|]*?[\\/])?|[;&|\n]\s*" + _PATH + r"|(?:/[ck]|-c|-command)\s+" + _PATH
             + r"|\b(?:start-process|start|call|sudo|exec|runas|nohup|npx|uvx)\s+(?:-filepath\s+)?" + _PATH + r")",
}
_MACRO_RX = re.compile(r"\{[A-Z_]+\}")


def expand(pattern: str) -> str:
    """The pattern with its {MACRO}s replaced (an unknown {NAME} is left as it is; `unknown_macros` reports it)."""
    for name, text in PATTERN_MACROS.items():
        pattern = pattern.replace(name, text)
    return pattern


def unknown_macros(pattern: str) -> list:
    return [m for m in _MACRO_RX.findall(pattern) if m not in PATTERN_MACROS]


@dataclass(frozen=True)
class Finding:
    signature_id: str
    title: str
    severity: str
    confidence: str
    message: str
    refs: tuple
    allowlisted: str = ""        # the allowlist reason when a local entry suppressed it

    def as_dict(self) -> dict:
        return {"signature": self.signature_id, "title": self.title, "severity": self.severity, "confidence": self.confidence,
                "message": self.message, "rows": list(self.refs), "allowlisted": self.allowlisted}


@dataclass
class RuleResult:
    findings: list = field(default_factory=list)
    considered: int = 0          # rows that passed the input and where filters
    skipped: int = 0             # rows left out because a field the signature needs was empty


class Pattern:
    """all / any / none lists of regular expressions over one text."""
    def __init__(self, spec: dict):
        self.all = [re.compile(expand(p), re.S | re.I) for p in spec.get("all", [])]
        self.any = [re.compile(expand(p), re.S | re.I) for p in spec.get("any", [])]
        self.none = [re.compile(expand(p), re.S | re.I) for p in spec.get("none", [])]

    @staticmethod
    def check(spec, label: str) -> list:
        if not isinstance(spec, dict) or set(spec) - {"all", "any", "none"}:
            return [f"{label} must be a table with all / any / none"]
        out = []
        for key in ("all", "any", "none"):
            value = spec.get(key, [])
            if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
                out.append(f"{label}.{key} must be a list of patterns")
                continue
            for p in value:
                if unknown_macros(p):
                    out.append(f"{label}.{key}: unknown macro {', '.join(unknown_macros(p))} in {p!r}")
                    continue
                try:
                    re.compile(expand(p))
                except re.error as exc:
                    out.append(f"{label}.{key}: bad pattern {p!r}: {exc}")
        if not spec.get("all") and not spec.get("any"):
            out.append(f"{label} needs at least one pattern in all or any")
        return out

    def matches(self, text: str) -> bool:
        return (all(rx.search(text) for rx in self.all) and (not self.any or any(rx.search(text) for rx in self.any))
                and not any(rx.search(text) for rx in self.none))


class Rule:
    """Base class. check_params returns problems with a signature's params; evaluate runs it over time-ordered records."""
    type = ""

    def __init__(self, sig: Signature):
        self.sig = sig
        w = sig.where
        self.actors = set(w.get("actors", ()))
        self.not_actors = set(w.get("not_actors", ()))
        self.tool_types = set(w.get("tool_types", ()))
        self.parent_rx = re.compile(w["parent_regex"], re.I | re.S) if w.get("parent_regex") else None
        self.match_on = sig.params.get("match_on", "normalized")

    @classmethod
    def check_params(cls, params) -> list:
        return ["params must be a table"] if not isinstance(params, dict) else []

    @staticmethod
    def _check_match_on(params) -> list:
        return [] if params.get("match_on", "normalized") in MATCH_ON else [f"match_on must be one of {', '.join(MATCH_ON)}"]

    def texts_of(self, record: Record) -> tuple:
        """The text(s) a row is matched on: normalized (default), raw, or both (a hit on either counts)."""
        raw = record.command[:MAX_MATCH_TEXT]
        if self.match_on == "raw":
            return (raw,)
        if self.match_on == "both":
            return (normalize(record.command).text, raw)
        return (normalize(record.command).text,)

    def matches(self, pattern: "Pattern", record: Record) -> bool:
        return any(pattern.matches(t) for t in self.texts_of(record))

    def select(self, records) -> tuple[list, int]:
        """Rows this signature may look at (input source, where filter) and how many were skipped for a missing needed field."""
        chosen, skipped = [], 0
        for r in records:
            if r.source not in self.sig.inputs:
                continue
            if self.actors and r.actor not in self.actors or r.actor in self.not_actors:
                continue
            if self.tool_types and r.tool_type not in self.tool_types:
                continue
            needed = list(self.sig.needs) + (["parent"] if self.parent_rx is not None else [])
            if any(not getattr(r, f, "") for f in needed if f not in ("pid", "truncated")):
                skipped += 1               # a field the signature relies on is empty: "cannot judge", not "clean"
                continue
            if self.parent_rx is not None and not self.parent_rx.search(r.parent):
                continue
            chosen.append(r)
        return chosen, skipped

    def finding(self, message: str, rows) -> Finding:
        s = self.sig
        return Finding(s.id, s.title, s.severity, s.confidence, message, tuple(r.ref() for r in list(rows)[:MAX_REFS]))

    def evaluate(self, records) -> RuleResult:
        raise NotImplementedError


class PatternRule(Rule):
    """One row matches the patterns."""
    type = "pattern"

    @classmethod
    def check_params(cls, params) -> list:
        return super().check_params(params) or (Pattern.check({k: v for k, v in params.items() if k != "match_on"}, "params")
                                                + cls._check_match_on(params))

    def evaluate(self, records) -> RuleResult:
        rows, skipped = self.select(records)
        pat = Pattern({k: v for k, v in self.sig.params.items() if k != "match_on"})
        result = RuleResult(considered=len(rows), skipped=skipped)
        for r in rows:
            if self.matches(pat, r):
                result.findings.append(self.finding("1 row matched", [r]))
        return result


class ThresholdRule(Rule):
    """At least `count` matching rows inside `window` seconds (non-overlapping bursts)."""
    type = "threshold"

    @classmethod
    def check_params(cls, params) -> list:
        problems = super().check_params(params)
        if problems:
            return problems
        problems += Pattern.check(params.get("match"), "params.match")
        for key in ("count", "window"):
            v = params.get(key)
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                problems.append(f"params.{key} must be a whole number from 1")
        return problems + cls._check_match_on(params)

    def evaluate(self, records) -> RuleResult:
        rows, skipped = self.select(records)
        pat = Pattern(self.sig.params["match"])
        need, window = self.sig.params["count"], self.sig.params["window"]
        hits = [r for r in rows if self.matches(pat, r)]
        result = RuleResult(considered=len(rows), skipped=skipped)
        i = 0
        while i < len(hits):
            j = i
            while j + 1 < len(hits) and (hits[j + 1].ts - hits[i].ts).total_seconds() <= window:
                j += 1
            if j - i + 1 >= need:
                result.findings.append(self.finding(f"{j - i + 1} matching rows within {window} s", hits[i:j + 1]))
                i = j + 1
            else:
                i += 1
        return result


class SequenceRule(Rule):
    """A `first` row followed by a `then` row within `within` seconds (optionally by the same actor)."""
    type = "sequence"

    @classmethod
    def check_params(cls, params) -> list:
        problems = super().check_params(params)
        if problems:
            return problems
        problems += Pattern.check(params.get("first"), "params.first") + Pattern.check(params.get("then"), "params.then")
        v = params.get("within")
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            problems.append("params.within must be a whole number from 1")
        if "same_actor" in params and not isinstance(params["same_actor"], bool):
            problems.append("params.same_actor must be true or false")
        return problems + cls._check_match_on(params)

    def evaluate(self, records) -> RuleResult:
        rows, skipped = self.select(records)
        first, then = Pattern(self.sig.params["first"]), Pattern(self.sig.params["then"])
        within, same_actor = self.sig.params["within"], self.sig.params.get("same_actor", True)
        result = RuleResult(considered=len(rows), skipped=skipped)
        recent: deque = deque()
        for r in rows:
            while recent and (r.ts - recent[0].ts).total_seconds() > within:
                recent.popleft()
            if self.matches(then, r):
                for earlier in reversed(recent):
                    if not same_actor or earlier.actor == r.actor:
                        result.findings.append(self.finding(f"second step within {within} s of the first", [earlier, r]))
                        break
            if self.matches(first, r):
                recent.append(r)
        return result


class SilenceRule(Rule):
    """One of the watched sources (the signature's `inputs`) stops writing while the others keep writing: a blinding indicator.

    For each watched source, every gap between two of its rows longer than `max_gap` seconds is a candidate, and so is the stretch
    from its last row to the newest row of any source (the source is silent NOW). A candidate becomes a finding only when the other
    watched sources wrote at least `others_min` rows inside it, so a PC that was off or asleep (every source silent) is not reported.
    A watched source with no rows at all is a finding too when the others wrote at least `others_min` rows. Needs two or more inputs.
    """
    type = "silence"

    @classmethod
    def check_params(cls, params) -> list:
        problems = super().check_params(params)
        for key in ("max_gap", "others_min"):
            v = params.get(key)
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                problems.append(f"params.{key} must be a whole number from 1")
        extra = set(params) - {"max_gap", "others_min"}
        return problems + ([f"params has unknown key(s): {', '.join(sorted(extra))}"] if extra else [])

    def evaluate(self, records) -> RuleResult:
        rows, skipped = self.select(records)
        max_gap, others_min = self.sig.params["max_gap"], self.sig.params["others_min"]
        result = RuleResult(considered=len(rows), skipped=skipped)
        if not rows:
            return result
        end = max(r.ts for r in records)
        by_source = {src: sorted((r for r in rows if r.source == src), key=lambda r: r.ts) for src in self.sig.inputs}

        def others_in(src, start, stop):
            return [r for o, rs in by_source.items() if o != src for r in rs if start < r.ts < stop]
        for src, mine in by_source.items():
            if not mine:
                seen = [r for rs in by_source.values() for r in rs]           # this source has none, so every row is another source's
                if len(seen) >= others_min:
                    result.findings.append(self.finding(f"{src} wrote no rows while the other source(s) wrote {len(seen)}", seen[:2]))
                continue
            edges = list(zip(mine, mine[1:])) + [(mine[-1], None)]
            for a, b in edges:
                stop = b.ts if b is not None else end
                gap = (stop - a.ts).total_seconds()
                if gap <= max_gap:
                    continue
                seen = others_in(src, a.ts, stop)
                if len(seen) >= others_min:
                    where = "and is still silent at the newest row" if b is None else "before its next row"
                    result.findings.append(self.finding(
                        f"{src} was silent for {int(gap // 60)} min {where} while the other source(s) wrote {len(seen)} rows",
                        [a] + ([b] if b is not None else [seen[-1]])))
        return result


RULE_TYPES = {cls.type: cls for cls in (PatternRule, ThresholdRule, SequenceRule, SilenceRule)}


def register_rule_type(cls) -> None:
    """Add a rule kind (a status-flip rule, a silence rule ...). Done once at start-up, before signatures are loaded."""
    if not cls.type or cls.type in RULE_TYPES:
        raise ValueError(f"rule type {cls.type!r} is empty or already registered")
    RULE_TYPES[cls.type] = cls


def build_rule(sig: Signature) -> Rule:
    return RULE_TYPES[sig.rule_type](sig)
