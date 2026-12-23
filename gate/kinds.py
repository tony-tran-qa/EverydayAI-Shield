"""Labels for a tool call: what kind of operation it is, and whether it touches security or privacy. The rules are data (kinds.toml).

The owner can add his own patterns in kinds.local.toml, in the gate's log folder, for example the names of private folders:

    privacy = ['my private folder']
"""
from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

RULES = Path(__file__).with_name("kinds.toml")
LOCAL_NAME = "kinds.local.toml"
TEXT_KEYS = ("command", "script", "file_path", "notebook_path", "path", "url")
_START = r"(?:^|[;&|({]\s*|\n\s*)"


@dataclass(frozen=True)
class Kind:
    id: str
    title: str
    topic: bool
    tools: frozenset
    patterns: tuple
    also: tuple


def _compiled(patterns) -> tuple:
    return tuple(re.compile(p.replace("{start}", _START)) for p in patterns)


def load(path=RULES, local=None) -> list:
    """The rules, with the owner's own patterns added. A local file that cannot be used is ignored: the built-in labels still work."""
    with open(path, "rb") as fh:
        rules = tomllib.load(fh)["kind"]
    own = {}
    try:
        own = {k: _compiled(p.lower() for p in v) for k, v in tomllib.loads(Path(local).read_text(encoding="utf-8")).items()} if local else {}
    except (OSError, ValueError, AttributeError, TypeError, re.error):
        pass
    return [Kind(r["id"], r["title"], bool(r.get("topic")), frozenset(r.get("tools", ())), _compiled(r.get("any", ())) + own.get(r["id"], ()), tuple(r.get("also", ()))) for r in rules]


def kinds_of(tool, tool_input, rules, exists=os.path.exists) -> list:
    """The ids that fit, in the order of the rules. Only the command, the path, the address and the tool's name are looked at, not a file's content."""
    given = tool_input if isinstance(tool_input, dict) else {}
    text = "\n".join([str(given[k]) for k in TEXT_KEYS if isinstance(given.get(k), str)] + [str(tool or "")]).lower()
    found = {r.id for r in rules if tool in r.tools or any(p.search(text) for p in r.patterns)}
    if tool == "Write":
        found.add("write" if exists(str(given.get("file_path") or "")) else "create")
    for r in rules:
        if r.id in found:
            found.update(r.also)
    return [r.id for r in rules if r.id in found]
