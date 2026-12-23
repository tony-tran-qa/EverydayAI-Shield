"""One finding as data: what was found, in which check, and (when the check knows it) exactly what it is about.

A check still writes its result as text lines, and those lines stay the truth: the window, the history and the log all read them. This
module puts the same findings next to the text as objects, so other code can point at "this MCP server entry" without reading a sentence.
A check that knows its target builds its lines from `Issue`, which is a normal string that also carries a kind and a target.

Rule: the objects never disagree with the text. `attach` compares them and falls back to the text when they differ.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

import history


class Issue(str):
    """A text line that remembers what it is about. It compares, joins and prints like any other string."""
    kind: str
    target: dict

    def __new__(cls, text, kind="", **target):
        self = super().__new__(cls, text)
        self.kind, self.target = kind, target
        return self


@dataclass(frozen=True)
class Finding:
    check_id: str
    status: str
    severity: str
    text: str
    kind: str = ""                                  # what sort of thing it is, for example "mcp_server"; "" when only the text is known
    target: dict = field(default_factory=dict)      # which one, for example {"client": "claude_code", "name": "files"}

    @property
    def id(self) -> str:
        """The same finding keeps its id between scans (changing process ids are ignored, as in the findings history)."""
        return hashlib.sha256("\n".join((self.check_id, *history.identity(self.status, self.text))).encode("utf-8", "replace")).hexdigest()[:12]

    @property
    def has_target(self) -> bool:
        return bool(self.kind and self.target)


def line_text(line) -> str:
    """A detail line in the form the findings history stores it."""
    return " ".join(str(line).split())[:300]


def from_issues(check_id, status, severity, issues, prefix="") -> list:
    return [Finding(check_id, status, severity, line_text(f"{prefix}{i}"), getattr(i, "kind", ""), dict(getattr(i, "target", {}))) for i in issues]


def derive(result) -> list:
    """The findings in a result's text, by the same rules the history uses."""
    return [Finding(result.check_id, status, result.severity, text) for status, text in history.findings(result).values()]


def attach(result) -> bool:
    """Fill result.findings. True when what the check supplied (if anything) matches its own text; False when it did not and the text won."""
    from_text = derive(result)
    supplied = list(result.findings)
    if supplied and {(f.status, f.text) for f in supplied} == {(f.status, f.text) for f in from_text}:
        return True
    result.findings = from_text
    return not supplied
