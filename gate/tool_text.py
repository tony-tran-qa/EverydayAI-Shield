"""What does this call of a tool do? Said as a command, so that the rules for commands fit every tool (tools.toml)."""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

RULES = Path(__file__).with_name("tools.toml")
SHELL = ("command", "script", "cmd", "code")
_VALUE = re.compile(r"\{(\w+)\}")


@dataclass(frozen=True)
class Said:
    text: str = ""                 # "" when the call does nothing that a rule knows
    typed: bool = False            # it was typed into a window, or put in the clipboard: it can be private


def load(path=RULES) -> list:
    rules = tomllib.loads(Path(path).read_text(encoding="utf-8"))["tool"]
    for r in rules:
        if not r["tools"] or not (r.get("says") or r.get("typed")):
            raise ValueError(f"{r['tools']}: says nothing")
    return rules


def said_by(tool: str, given, rules: list) -> Said:
    given = given if isinstance(given, dict) else {}
    for r in rules:
        if tool in r["tools"] and all(str(given.get(k)).lower() == str(v).lower() for k, v in r.get("when", {}).items()):          # some clients send "true" and not true
            if r.get("typed"):
                return Said("\n".join(t for k in r["typed"] for t in _texts(given.get(k))), True)
            return Said(" ".join(p for p in (_fill(piece, given) for piece in r["says"]) if p))
    return Said(next((t for k in SHELL if (t := " ".join(_texts(given.get(k))))), ""))


def _texts(value) -> list:
    """Every text in a value, also in lists in it."""
    return [value] if isinstance(value, str) else [t for v in value for t in _texts(v)] if isinstance(value, list) else []


def _fill(piece: str, given: dict) -> str:
    """The piece with its values in quotes, as PowerShell reads them, or "" when a value is missing."""
    def quoted(value):
        return ", ".join(map(quoted, value)) if isinstance(value, list) else "'" + str(value).replace("'", "''") + "'"
    if any(given.get(name) in (None, "", []) for name in _VALUE.findall(piece)):
        return ""
    return _VALUE.sub(lambda m: quoted(given[m[1]]), piece)
