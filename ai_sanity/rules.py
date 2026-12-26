"""Rule classes: how a signature's params turn into findings. A new kind of rule is a new class registered in RULE_TYPES; no
other file changes.

Matching is on normalized command text (normalize.py) unless params.match_on is "raw" or "both" (a hit on either counts). Findings point at rows (file, line,
record id); they never copy the command text.
"""
from __future__ import annotations

import bisect
import ntpath
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import timedelta

from .memory import SHARED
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
        self.written = tuple(tuple(rx.pattern for rx in group) for group in (self.all, self.any, self.none))      # the same pattern in the next run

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
        return SHARED.answer(self.written, text, self.compare)

    def compare(self, text: str) -> bool:
        return (all(rx.search(text) for rx in self.all) and (not self.any or any(rx.search(text) for rx in self.any))
                and not any(rx.search(text) for rx in self.none))


class Rule:
    """Base class. check_params returns problems with a signature's params; evaluate runs it over time-ordered records."""
    type = ""

    def __init__(self, sig: Signature, context: dict | None = None):
        self.sig = sig
        self.context = context or {}          # settings the app supplies at run time (for example protected folders); never read from a file here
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

    def not_runnable(self) -> str:
        """Why this rule cannot run right now (a setting the app has not supplied), or "" when it can. The engine then reports it as
        not_run with that reason instead of "clean"."""
        return ""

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


class LineageRule(Rule):
    """Who started what: a row's command matches `child` and its `parent` does (parent_is) or does not (parent_not) match a pattern.

    params.rules is a list of tables: name, child (all / any / none patterns), and exactly one of parent_is / parent_not (a regex over the
    parent text). Needs the parent field, so only rows that carry one (Sysmon) are judged; a row without it is skipped, not clean.
    """
    type = "lineage"

    @classmethod
    def check_params(cls, params) -> list:
        problems = super().check_params(params)
        if problems:
            return problems
        entries = params.get("rules")
        extra = set(params) - {"rules", "match_on"}
        if extra:
            problems.append(f"params has unknown key(s): {', '.join(sorted(extra))}")
        if not isinstance(entries, list) or not entries:
            return problems + ["params.rules must be a non-empty list"]
        for n, e in enumerate(entries, 1):
            label = f"params.rules[{n}]"
            if not isinstance(e, dict) or set(e) - {"name", "child", "parent_is", "parent_not"}:
                problems.append(f"{label} needs name, child and one of parent_is / parent_not only")
                continue
            if not isinstance(e.get("name"), str) or not e["name"].strip():
                problems.append(f"{label}.name must be text")
            problems += Pattern.check(e.get("child"), f"{label}.child")
            if ("parent_is" in e) == ("parent_not" in e):
                problems.append(f"{label} needs exactly one of parent_is / parent_not")
                continue
            key = "parent_is" if "parent_is" in e else "parent_not"
            try:
                re.compile(e[key])
            except (re.error, TypeError):
                problems.append(f"{label}.{key} is not a valid pattern")
        return problems + cls._check_match_on(params)

    def evaluate(self, records) -> RuleResult:
        rows, skipped = self.select(records)
        compiled = []
        for e in self.sig.params["rules"]:
            positive = "parent_is" in e
            compiled.append((e["name"], Pattern(e["child"]), re.compile(e["parent_is" if positive else "parent_not"], re.I | re.S), positive))
        result = RuleResult(considered=len(rows), skipped=skipped)
        for r in rows:
            for name, child, parent_rx, positive in compiled:
                if self.matches(child, r) and bool(parent_rx.search(r.parent)) == positive:
                    result.findings.append(self.finding(f"unexpected lineage: {name}", [r]))
        return result


_DRIVE_PATH = re.compile(r"[a-z]:[\\/][^\s\"'|;<>]*", re.I)
_QUOTED = re.compile(r"""(["'])(.*?)\1""", re.S)
_VARIABLE = re.compile(r"\$|%[^%\s]+%|\$\(|`")
MAX_PATHS = 40


def _norm_path(path: str) -> str:
    """A Windows path in one comparable shape: forward slashes turned, dots resolved, lower case, no trailing slash."""
    cut = re.split(r"[*?]", path.strip().strip(",)"), maxsplit=1)[0]          # a wildcard names the folder it sits in
    return ntpath.normpath(cut).lower().rstrip("\\") if cut else ""


def paths_in(command: str) -> tuple[list, bool]:
    """(resolved absolute drive paths named in the command, whether a path-like argument could not be resolved).

    Quoted text is read first (a quoted path may hold spaces), then bare words. A path that holds a variable ($x, %x%, a sub-expression)
    cannot be known without running the command, so it is only reported as unresolved. Nothing is expanded or executed.
    """
    raw = command[:MAX_MATCH_TEXT]
    found, unresolved = [], False
    rest = raw
    for _quote, body in _QUOTED.findall(raw):
        rest = rest.replace(body, " ", 1)
        if _VARIABLE.search(body):
            unresolved = unresolved or bool(re.search(r"[\\/]", body)) or body.lstrip().startswith(("$", "%"))
            continue
        if re.match(r"[a-z]:[\\/]", body.strip(), re.I):           # a quoted path may hold spaces: take all of it
            found.append(_norm_path(body))
    for token in re.split(r"\s+", rest):
        token = token.strip(",;()")
        if not token:
            continue
        if _VARIABLE.search(token):
            unresolved = unresolved or bool(re.search(r"[\\/]", token)) or token.startswith(("$", "%"))
            continue
        m = _DRIVE_PATH.match(token)
        if m:
            found.append(_norm_path(m.group(0)))
    return [p for p in dict.fromkeys(found) if p][:MAX_PATHS], unresolved


def touches(path: str, root: str) -> bool:
    """True when `path` is the root, inside it, or a folder above it (deleting a parent deletes the root)."""
    return path == root or path.startswith(root + "\\") or root.startswith(path + "\\")


class BoundaryRule(Rule):
    """A verb (for example delete) aimed at a path inside a folder the app has marked as protected.

    The folders are NOT in the signature (they are personal): the app passes them at run time as context[params.roots_key]. Without
    them the rule reports not_run, never "clean". A row whose verb matches but whose target holds a variable cannot be judged and is
    counted as skipped. Only absolute drive paths are resolved; nothing is expanded, opened or run.
    """
    type = "boundary"

    @classmethod
    def check_params(cls, params) -> list:
        problems = super().check_params(params)
        if problems:
            return problems
        extra = set(params) - {"verb", "roots_key", "match_on"}
        if extra:
            problems.append(f"params has unknown key(s): {', '.join(sorted(extra))}")
        problems += Pattern.check(params.get("verb"), "params.verb")
        key = params.get("roots_key")
        if not isinstance(key, str) or not re.match(r"^[a-z_]+$", key):
            problems.append("params.roots_key must be a lower-case name")
        return problems + cls._check_match_on(params)

    def roots(self) -> list:
        raw = self.context.get(self.sig.params.get("roots_key", ""), ())
        return [r for r in (_norm_path(x) for x in raw if isinstance(x, str)) if r and not re.fullmatch(r"[a-z]:", r)]

    def not_runnable(self) -> str:
        return "" if self.roots() else f"no protected folders were supplied ({self.sig.params.get('roots_key')})"

    def evaluate(self, records) -> RuleResult:
        rows, skipped = self.select(records)
        roots = self.roots()
        verb = Pattern(self.sig.params["verb"])
        result = RuleResult(considered=0, skipped=skipped)
        for r in rows:
            if not self.matches(verb, r):
                continue
            targets, unresolved = paths_in(r.command)
            hit = next((t for t in targets if any(touches(t, root) for root in roots)), None)
            if hit is not None:
                result.considered += 1
                result.findings.append(self.finding("the command aims a delete at a protected folder", [r]))
            elif unresolved and not targets:
                result.skipped += 1                    # the target is a variable: cannot be judged, which is not the same as clean
            else:
                result.considered += 1
        return result


class ClaimRule(Rule):
    """A report that an action happened, with no trace of it in what the PC recorded around that time.

    The claim rows (params.claim_source, the assistant's own reports) are scanned for keys (file names, git verbs ...). The claim is
    supported when at least one key appears in the command text of any other watched row within [before, after] seconds of it. A claim
    with no key, or with no observed row at all in its window (the log may simply have been silent: S02 covers that), is skipped, not
    flagged. A report is a statement, not evidence, so the finding says "no trace", not "false".
    """
    type = "claim"

    @classmethod
    def check_params(cls, params) -> list:
        problems = super().check_params(params)
        if problems:
            return problems
        extra = set(params) - {"claim_source", "keys", "before", "after", "claim_location", "claim_skip_tool_type"}
        if extra:
            problems.append(f"params has unknown key(s): {', '.join(sorted(extra))}")
        if not isinstance(params.get("claim_source"), str) or not params.get("claim_source"):
            problems.append("params.claim_source must be a source id")
        if "claim_location" in params and (not isinstance(params["claim_location"], str) or not params["claim_location"]):
            problems.append("params.claim_location must be a location name such as pc")
        if "claim_skip_tool_type" in params:
            skip = params["claim_skip_tool_type"]
            try:
                if not skip:
                    raise TypeError
                re.compile(skip)                  # a non-text value raises TypeError here too
            except (re.error, TypeError):
                problems.append("params.claim_skip_tool_type must be a valid pattern")
        keys = params.get("keys")
        if not isinstance(keys, list) or not keys or not all(isinstance(k, str) and k for k in keys):
            problems.append("params.keys must be a non-empty list of patterns")
        else:
            for k in keys:
                try:
                    re.compile(k)
                except re.error as exc:
                    problems.append(f"params.keys: bad pattern {k!r}: {exc}")
        for key in ("before", "after"):
            v = params.get(key)
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                problems.append(f"params.{key} must be a whole number from 0")
        return problems

    def evaluate(self, records) -> RuleResult:
        rows, skipped = self.select(records)
        p = self.sig.params
        keys = [re.compile(k, re.I) for k in p["keys"]]
        claims = [r for r in rows if r.source == p["claim_source"]]
        if p.get("claim_location"):                    # a cloud-side step leaves no trace on the PC by definition: out of scope
            claims = [r for r in claims if r.location == p["claim_location"]]
        skip_type = re.compile(p["claim_skip_tool_type"], re.I) if p.get("claim_skip_tool_type") else None
        seen = sorted((r for r in rows if r.source != p["claim_source"]), key=lambda r: r.ts)
        stamps = [r.ts for r in seen]
        texts = [r.command.lower() for r in seen]
        result = RuleResult(considered=0, skipped=skipped)
        for c in claims:
            if skip_type is not None and skip_type.search(c.tool_type):     # the log cannot see this kind of step (a bridge file move, a read)
                result.skipped += 1
                continue
            tokens = list(dict.fromkeys(m.group(0).lower() for k in keys for m in k.finditer(c.command[:MAX_MATCH_TEXT])))[:MAX_REFS]
            lo = bisect.bisect_left(stamps, c.ts - timedelta(seconds=p["before"]))
            hi = bisect.bisect_right(stamps, c.ts + timedelta(seconds=p["after"]))
            if not tokens or lo == hi:
                result.skipped += 1
                continue
            result.considered += 1
            if not any(t in text for t in tokens for text in texts[lo:hi]):
                result.findings.append(self.finding("a reported action has no trace in the local rows around it", [c]))
        return result


RULE_TYPES = {cls.type: cls for cls in (PatternRule, ThresholdRule, SequenceRule, SilenceRule, LineageRule, BoundaryRule, ClaimRule)}


def register_rule_type(cls) -> None:
    """Add a rule kind (a status-flip rule, a silence rule ...). Done once at start-up, before signatures are loaded."""
    if not cls.type or cls.type in RULE_TYPES:
        raise ValueError(f"rule type {cls.type!r} is empty or already registered")
    RULE_TYPES[cls.type] = cls


def build_rule(sig: Signature, context: dict | None = None) -> Rule:
    return RULE_TYPES[sig.rule_type](sig, context)
