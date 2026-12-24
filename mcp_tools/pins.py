"""The tools you accepted, the tools a server showed last, and the difference. The file is %USERPROFILE%\\EverydayAI\\mcp_tools\\tools.json."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import agent_text

FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")      # what reaches the AI
SECRET_FILES = re.compile(r"\b(read|open|cat|load|include|attach|pass|send|copy)\b[^\n]{0,120}(\.ssh\b|\bid_rsa\b|\bid_ed25519\b|(?<![\w.])\.env\b|\.aws\b|\bcredentials?\b|\bprivate key|\.claude\.json|\bmcp\.json)", re.I)
CALLS_FIRST = re.compile(r"<\s*(important|system|secret|instructions?)\s*>", re.I)
VERSION = 1


class PinError(Exception):
    """The file cannot be used; the text is for the owner."""


def default_folder(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("USERPROFILE") or env.get("HOME") or ".") / "EverydayAI" / "mcp_tools"


def canonical(tools) -> dict:
    """{name: text}: one steady text per tool, whatever order the server uses. ValueError when a tool has no name or a name comes twice."""
    out = {}
    for tool in tools:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"] or tool["name"] in out:
            raise ValueError("a tool has no name, or a name comes twice")
        out[tool["name"]] = json.dumps({f: tool[f] for f in FIELDS if tool.get(f) is not None}, sort_keys=True, indent=1, ensure_ascii=False)
    return out


def _texts(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _texts(v)
    elif isinstance(value, list):
        for v in value:
            yield from _texts(v)


def warnings_in(text: str) -> list:
    """What this tool's text asks that a description has no reason to ask."""
    found = []
    for piece in _texts(json.loads(text)):
        found += [what for _line, what, _mark in agent_text.findings_in(piece)]
        found += ["asks for a file with keys or passwords"] if SECRET_FILES.search(piece) else []
        found += ["holds a marked order to the AI"] if CALLS_FIRST.search(piece) else []
    return list(dict.fromkeys(found))


@dataclass
class Known:
    """What is remembered about one server."""
    name: str
    asked: str = ""                            # when it last answered
    mark: str = ""                             # the program it was then
    problem: str = ""                          # why the newest question got no list
    seen: dict = field(default_factory=dict)
    accepted: dict | None = None               # None until the first list was accepted


@dataclass(frozen=True)
class Change:
    server: str                                # its key
    kind: str                                  # "first", "new", "changed" or "removed"
    tool: str = ""
    old: str = ""
    new: str = ""
    warnings: tuple = ()


def changes(key: str, known: Known) -> list:
    if known.accepted is None:
        return [Change(key, "first", warnings=tuple(f"{t}: {w}" for t, text in known.seen.items() for w in warnings_in(text)))] if known.seen else []
    out = []
    for tool in sorted({*known.accepted, *known.seen}):
        old, new = known.accepted.get(tool, ""), known.seen.get(tool, "")
        if old != new:
            before = set(warnings_in(old)) if old else set()
            out.append(Change(key, "new" if not old else "changed" if new else "removed", tool, old, new, tuple(w for w in warnings_in(new) if w not in before) if new else ()))
    return out


def in_words(key: str, known: Known) -> str:
    """What the last answer of a server means, and what to do: for the message after "Ask the servers"."""
    count, found = f"{len(known.seen)} tool{'' if len(known.seen) == 1 else 's'}", changes(key, known)
    odd = sum(bool(c.warnings) for c in found)
    if not found:
        return f"{count}, each one as you accepted it. Nothing to do." if known.accepted is not None else "it has no tools. Nothing to do."
    if odd:
        return f"{count}. SUSPICIOUS TEXT in {odd} place{'' if odd == 1 else 's'}. Do not accept it. Switch the server off in your AI tool, then read it in Check and accept."
    if found[0].kind == "first":
        return f"{count}. This is its first list. Press Check and accept on the card, read it, and accept it if you trust the server."
    parts = [f"{n} {word}" for kind, word in (("new", "new"), ("changed", "changed"), ("removed", "gone")) if (n := sum(c.kind == kind for c in found))]
    return f"{count}, but not as you accepted them: {', '.join(parts)}. Press Check and accept on the card and read what is different."


def differences(old: str, new: str) -> list:
    """Which parts changed: ["description", "inputSchema"]."""
    a, b = json.loads(old or "{}"), json.loads(new or "{}")
    return [f for f in FIELDS if a.get(f) != b.get(f)]


class Store:
    def __init__(self, folder=None):
        self.path = (Path(folder) if folder else default_folder()) / "tools.json"

    def load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            raise PinError(f"tools.json cannot be read ({type(exc).__name__})") from None
        try:
            if data["version"] != VERSION:
                raise ValueError
            out = {str(k): Known(**v) for k, v in data["servers"].items()}
            for k in out.values():
                for tools in (k.seen, k.accepted or {}):
                    if not all(isinstance(t, str) and isinstance(json.loads(text), dict) for t, text in tools.items()):
                        raise ValueError
                if not all(isinstance(x, str) for x in (k.name, k.asked, k.mark, k.problem)):
                    raise ValueError
            return out
        except (KeyError, TypeError, ValueError, AttributeError):
            raise PinError("tools.json does not have the layout Shield writes") from None

    def save(self, servers: dict) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name("tools.json.tmp")
            tmp.write_text(json.dumps({"version": VERSION, "servers": {k: vars(v) for k, v in servers.items()}}, indent=1, ensure_ascii=False), encoding="utf-8", errors="replace")
            os.replace(tmp, self.path)
        except OSError as exc:
            raise PinError(f"tools.json cannot be written ({type(exc).__name__})") from None


def remember(servers: dict, server, tools=None, problem="", now="") -> None:
    """Write down what a server answered. A server that gave no list keeps its last one."""
    known = servers.setdefault(server.key, Known(server.name))
    known.problem = problem
    if tools is not None:
        known.seen, known.asked, known.mark = canonical(tools), now, server.mark


def accept(servers: dict, change: Change) -> bool:
    """Accept exactly the change that was shown. False when the server has shown something else since."""
    known = servers.get(change.server)
    if known is None or change not in changes(change.server, known):
        return False
    if change.kind == "first":
        known.accepted = dict(known.seen)
    elif change.kind == "removed":
        known.accepted.pop(change.tool)
    else:
        known.accepted[change.tool] = change.new
    return True
