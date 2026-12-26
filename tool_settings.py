"""The settings files of AI tools: which of their settings start programs or allow something, what of that got lost, and putting only that back.

An AI tool writes its own things in the same file all the time, so only PARTS are compared, and only what got lost is put back; everything else in the file stays as it is now. The copies are kept
by undo/store.py in a folder of their own, %USERPROFILE%\\EverydayAI\\settings, and never leave this PC. A settings file can hold keys. A copy holds them as well, in your own user folder like the
file itself; they are never shown.
"""
from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path

from mcp_tools import servers
from undo.store import Store, UndoError, default_root

PARTS = ("mcpServers", "hooks", "permissions")
ALSO = (r"%USERPROFILE%\.claude\settings.json",)
DESKTOP = r"claude\claude_desktop_config.json"


def store() -> Store:
    return Store(default_root().parent / "settings")


def files(config: dict, env=None) -> list:
    """The settings files whose folder is there, each once."""
    paths = [servers.expand(text, env) for text in (*config.get("mcp_paths", []), *ALSO)]
    return [p for p in dict.fromkeys(paths) if p.parent.is_dir()]


def parse(data: bytes) -> dict | None:
    """None when it is no settings file that can be read."""
    try:
        found = json.loads(data.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        return None
    return found if isinstance(found, dict) else None


def entries(settings) -> dict:
    """{(part, name): value} of what is compared."""
    return {(part, str(name)): value for part in PARTS for name, value in (_part(settings, part)).items()}


def _part(settings, part) -> dict:
    found = (settings or {}).get(part)
    return found if isinstance(found, dict) else {}


def compare(before, now) -> tuple:
    """-> ([(part, name)] that are gone, that are changed, that are new)"""
    old, new = entries(before), entries(now)
    return [k for k in old if k not in new], [k for k in old if k in new and old[k] != new[k]], [k for k in new if k not in old]


def merged(before, now, keys) -> bytes:
    """The settings as they are now, with these entries as they were before. All of the earlier ones when the file cannot be read now."""
    if now is None:
        return _text(before)
    out = {**now}
    for part, name in keys:
        out[part] = {**_part(out, part), name: _part(before, part)[name]}
    return _text(out)


def _text(settings: dict) -> bytes:
    return (json.dumps(settings, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def shown(key, value) -> str:
    """One entry for the owner to read, without anything that looks like a key."""
    part, name = key
    if part == "mcpServers":
        server = servers.make("", name, value, dict(os.environ))
        return f"server {name}: {server.shown if server.command else server.problem}"
    return f"{part}, {name}: " + _masked(value)


def _masked(value) -> str:
    text = json.dumps(value, ensure_ascii=False)
    return " ".join("***" if servers.LONG_KEY.search(word) else word for word in text.split(" "))[:400]


def look(file: Path, keep: Store) -> tuple:
    """Keeps a copy when the file is new or other. -> (what it held when all was well, what it holds now, the snapshot of now)"""
    now = keep.take(file.parent, only=(file.name,))
    good = keep.start(file.parent)
    return _content(keep, good, file.name), _content(keep, now, file.name), now


def _content(keep: Store, snap, name: str):
    kept = snap.files.get(name) if snap else None
    if kept is None:
        return {}
    if not kept.sha:
        raise UndoError(f"{name} could not be read, so there is no copy of it")
    return parse(keep.get(kept.sha))


def write(file: Path, data: bytes, keep: Store, seen=None):
    """A copy of what the file holds now, then the new content, and that is how it should be from now on. Only when it still holds what was seen. UndoError when that does not work."""
    snap = seen or keep.take(file.parent, only=(file.name,))
    kept = snap.files.get(file.name)
    keep.put_back(file.parent, file.name, keep.put(data), kept.sha if kept else "")
    keep.accept(file.parent, file.name, keep.take(file.parent, only=(file.name,), now=datetime.now()).files[file.name])

