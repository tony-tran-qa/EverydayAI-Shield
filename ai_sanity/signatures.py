"""A signature: what it looks for, how severe it is, where it comes from, and the fixtures that prove it works.

Signatures are DATA (signatures/Snn.toml), not code. The schema below is checked when a file is loaded; a file that does not
pass is left out and reported, never half-used. Rule behaviour lives in rules.py; a new kind of rule registers there.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .records import FIELDS

SEVERITIES = ("low", "medium", "high")
CONFIDENCES = ("low", "medium", "high")
STATUSES = ("draft", "active", "retired")
ID_RX = re.compile(r"^S\d{2,3}$")
SOURCE_RX = re.compile(r"^[a-z0-9_]+$")
REFERENCE_KEYS = ("owasp_mcp", "owasp_asi", "owasp_llm", "attack", "other")
TOP_KEYS = {"id", "title", "version", "status", "severity", "confidence", "rule_type", "inputs", "needs", "source", "logic",
            "false_positives", "evasion", "references", "where", "params", "tests", "fixture_context"}
REQUIRED_KEYS = ("id", "title", "version", "status", "severity", "confidence", "rule_type", "inputs", "needs", "source", "params",
                 "tests")
WHERE_KEYS = {"actors", "not_actors", "tool_types", "parent_regex"}
FIXTURE_ROW_KEYS = set(FIELDS)


@dataclass(frozen=True)
class Signature:
    id: str
    title: str
    version: int
    status: str
    severity: str
    confidence: str
    rule_type: str
    inputs: tuple
    needs: tuple
    source: str
    params: dict
    where: dict
    references: dict
    tests: tuple
    logic: str = ""
    false_positives: str = ""
    evasion: str = ""
    file: str = ""
    sha256: str = ""
    fixture_context: dict = field(default_factory=dict)      # run-time settings the signature's own fixtures run with (neutral values only)


def _strings(value, label: str, problems: list, allowed=None, rx=None) -> tuple:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        problems.append(f"{label} must be a list of text values")
        return ()
    for v in value:
        if allowed is not None and v not in allowed:
            problems.append(f"{label}: unknown value {v!r}")
        if rx is not None and not rx.match(v):
            problems.append(f"{label}: bad value {v!r}")
    return tuple(value)


def build(data: dict, file: str, sha256: str, rule_types: dict) -> tuple[Signature | None, list]:
    """Turn decoded TOML into a Signature. Returns (signature, problems); no signature when there is any problem."""
    where_am_i = file or "signature"
    problems: list[str] = []
    if not isinstance(data, dict):
        return None, [f"{where_am_i}: not a table"]
    for key in data:
        if key not in TOP_KEYS:
            problems.append(f"unknown key: {key}")
    for key in REQUIRED_KEYS:
        if key not in data:
            problems.append(f"missing key: {key}")
    if problems:
        return None, [f"{where_am_i}: {p}" for p in problems]

    sid = data["id"]
    if not isinstance(sid, str) or not ID_RX.match(sid):
        problems.append("id must look like S15")
    elif file and file != f"{sid}.toml":
        problems.append(f"file name must be {sid}.toml")
    for key in ("title", "source"):
        if not isinstance(data[key], str) or not data[key].strip():
            problems.append(f"{key} must be text")
    if isinstance(data["version"], bool) or not isinstance(data["version"], int) or data["version"] < 1:
        problems.append("version must be a whole number from 1")
    for key, allowed in (("status", STATUSES), ("severity", SEVERITIES), ("confidence", CONFIDENCES)):
        if data[key] not in allowed:
            problems.append(f"{key} must be one of {', '.join(allowed)}")
    rtype = data["rule_type"]
    cls = rule_types.get(rtype)
    if cls is None:
        problems.append(f"unknown rule_type: {rtype!r}")
    inputs = _strings(data["inputs"], "inputs", problems, rx=SOURCE_RX)
    needs = _strings(data["needs"], "needs", problems, allowed=FIELDS)
    if not inputs:
        problems.append("inputs must not be empty")
    where = data.get("where", {})
    if not isinstance(where, dict) or set(where) - WHERE_KEYS:
        problems.append("where has unknown keys")
        where = {}
    else:
        for key in ("actors", "not_actors", "tool_types"):
            if key in where:
                _strings(where[key], f"where.{key}", problems)
        if "parent_regex" in where:
            try:
                re.compile(where["parent_regex"])
            except (re.error, TypeError):
                problems.append("where.parent_regex is not a valid pattern")
    refs = data.get("references", {})
    if not isinstance(refs, dict) or set(refs) - set(REFERENCE_KEYS):
        problems.append("references has unknown keys")
        refs = {}
    else:
        for key, value in refs.items():
            _strings(value, f"references.{key}", problems)
    params = data["params"]
    if cls is not None:
        problems.extend(f"params: {p}" for p in cls.check_params(params))
    tests = data["tests"]
    if not isinstance(tests, list) or not tests:
        problems.append("tests must be a non-empty list")
        tests = []
    expects = set()
    for number, test in enumerate(tests, 1):
        label = f"tests[{number}]"
        if not isinstance(test, dict) or set(test) - {"name", "expect", "rows"}:
            problems.append(f"{label}: needs name, expect, rows only")
            continue
        if test.get("expect") not in ("hit", "clean"):
            problems.append(f"{label}: expect must be hit or clean")
        expects.add(test.get("expect"))
        rows = test.get("rows")
        if not isinstance(test.get("name"), str) or not isinstance(rows, list) or not rows:
            problems.append(f"{label}: needs a name and at least one row")
            continue
        for row in rows:
            if not isinstance(row, dict) or set(row) - FIXTURE_ROW_KEYS or "source" not in row or "command" not in row:
                problems.append(f"{label}: each row needs source and command and only record fields")
                break
    if tests and expects != {"hit", "clean"}:
        problems.append("tests need at least one hit and one clean fixture")
    fixture_context = data.get("fixture_context", {})
    if not isinstance(fixture_context, dict):
        problems.append("fixture_context must be a table")
        fixture_context = {}
    for key in ("logic", "false_positives", "evasion"):
        if key in data and not isinstance(data[key], str):
            problems.append(f"{key} must be text")
    if problems:
        return None, [f"{where_am_i}: {p}" for p in problems]
    return Signature(id=sid, title=data["title"], version=data["version"], status=data["status"], severity=data["severity"],
                     confidence=data["confidence"], rule_type=rtype, inputs=inputs, needs=needs, source=data["source"],
                     params=params, where=where, references=refs, tests=tuple(tests), logic=data.get("logic", ""),
                     false_positives=data.get("false_positives", ""), evasion=data.get("evasion", ""), file=file,
                     sha256=sha256, fixture_context=fixture_context), []
