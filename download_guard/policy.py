"""The policy: which file extensions belong to which risk class, and which rules are on, how serious, and what they say.

It is data (policy.toml next to this file), not code, so a rule can be switched off or made louder from config.local.json without touching
the program. Overrides look like {"rules": {"T05": {"enabled": false, "severity": "LOW"}}, "classes": {"script": ["ps1", "vbs"]}} and a
class list replaces the shipped one. A mistake in a data file becomes an entry in `Policy.problems` (shown by the check), never a crash,
and the shipped value is kept.
"""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .model import SEVERITIES

DEFAULT_POLICY = Path(__file__).with_name("policy.toml")
WEB_ZONES = (3, 4)                  # Internet, Untrusted: the zones a browser or mail client writes for a download


@dataclass(frozen=True)
class Rule:
    rule_id: str
    enabled: bool
    severity: str
    title: str
    detail: str = ""


@dataclass
class Policy:
    classes: dict = field(default_factory=dict)        # class name -> frozenset of extensions
    decoys: frozenset = frozenset()                    # extensions a disguised program likes to pretend to be
    partial: frozenset = frozenset()                   # extensions of downloads still in progress
    rules: dict = field(default_factory=dict)          # rule id -> Rule
    problems: list = field(default_factory=list)

    def class_of(self, ext: str):
        ext = (ext or "").lower().lstrip(".")
        for name, exts in self.classes.items():
            if ext in exts:
                return name
        return None

    def rule(self, rule_id: str):
        """The rule when it exists and is switched on, else None."""
        r = self.rules.get(rule_id)
        return r if r is not None and r.enabled else None


def _exts(values, where: str, problems: list):
    if not isinstance(values, (list, tuple)) or not all(isinstance(v, str) for v in values):
        problems.append(f"{where}: expected a list of extensions")
        return None
    return frozenset(v.lower().lstrip(".") for v in values if v.strip())


def load(path=None, overrides=None) -> Policy:
    problems: list = []
    try:
        data = tomllib.loads(Path(path or DEFAULT_POLICY).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return Policy(problems=[f"policy file unreadable: {type(exc).__name__}"])
    overrides = overrides if isinstance(overrides, dict) else {}
    classes: dict = {}
    for name, values in (data.get("classes") or {}).items():
        got = _exts(overrides.get("classes", {}).get(name, values), f"classes.{name}", problems)
        classes[name] = got if got is not None else _exts(values, name, [])
    for name in overrides.get("classes", {}):
        if name not in classes:
            problems.append(f"classes.{name}: not a known class (ignored)")
    lists = {}
    for key in ("decoys", "partial"):
        lists[key] = _exts((data.get("lists") or {}).get(key, []), f"lists.{key}", problems) or frozenset()
    rules: dict = {}
    for rule_id, cfg in (data.get("rules") or {}).items():
        rules[rule_id] = Rule(rule_id, bool(cfg.get("enabled", True)), str(cfg.get("severity", "LOW")), str(cfg.get("title", rule_id)), str(cfg.get("detail", "")))
    for rule_id, change in (overrides.get("rules") or {}).items():
        base = rules.get(rule_id)
        if base is None or not isinstance(change, dict):
            problems.append(f"rules.{rule_id}: not a known rule (ignored)")
            continue
        severity = str(change.get("severity", base.severity)).upper()
        if severity not in SEVERITIES:
            problems.append(f"rules.{rule_id}.severity: {severity!r} is not one of {', '.join(SEVERITIES)} (kept {base.severity})")
            severity = base.severity
        rules[rule_id] = Rule(rule_id, bool(change.get("enabled", base.enabled)), severity, base.title, base.detail)
    for rule_id, r in rules.items():
        if r.severity not in SEVERITIES:
            problems.append(f"rules.{rule_id}.severity: {r.severity!r} is not one of {', '.join(SEVERITIES)}")
            rules[rule_id] = Rule(rule_id, r.enabled, "LOW", r.title, r.detail)
    return Policy(classes, lists["decoys"], lists["partial"], rules, problems)
