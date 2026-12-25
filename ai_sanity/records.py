"""One activity row, checked and typed. Anything that does not fit the contract is quarantined with a reason, never matched.

Rows come from the Handler's day files (or, later, its SQLite table: the field names are the same). The command text is
untrusted data: it may carry instructions aimed at an LLM or text built to fool a matcher, so it is only ever matched, never run.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

# The Handler's activity.FIELDS. Only ts, source and command are required; a missing one of the others becomes "".
FIELDS = ("record_id", "ts", "collected_ts", "location", "source", "tool_type", "actor", "recorded_by", "pid", "parent",
          "direction", "command", "command_sha1", "truncated", "chain")
REQUIRED = ("ts", "source", "command")

# Rows written before the assistant labels were renamed still carry the old names (the Handler maps them the same way).
ACTOR_ALIASES = {"ai-tool": "claude dsk", "self-report": "claude-cld"}

# Longest value accepted per text field. A longer one is a malformed row (or an attack on the matcher), so it is quarantined.
TEXT_LIMITS = {"record_id": 120, "ts": 40, "collected_ts": 40, "location": 20, "source": 40, "tool_type": 100, "actor": 40,
               "recorded_by": 40, "parent": 1200, "direction": 8, "command": 100_000, "command_sha1": 64, "chain": 80}


@dataclass(frozen=True, slots=True)
class Record:
    record_id: str
    ts: datetime              # always timezone-aware
    ts_assumed_utc: bool      # True when the stored time had no offset and UTC was assumed
    source: str
    tool_type: str
    actor: str
    parent: str
    command: str
    command_sha1: str
    location: str
    direction: str
    pid: int | None
    truncated: bool
    file: str = ""            # where it was read from; findings point here instead of copying the command
    line: int = 0

    def ref(self) -> dict:
        return {"file": self.file, "line": self.line, "record_id": self.record_id, "ts": self.ts.isoformat(timespec="seconds"),
                "source": self.source, "sha1": self.command_sha1}     # a hash, never the text: lets an app group repeats of one command


def parse_ts(text: str) -> tuple[datetime | None, bool]:
    """(time, assumed_utc). None when the text is not an ISO time."""
    try:
        value = datetime.fromisoformat(text.strip())
    except (ValueError, AttributeError):
        return None, False
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc), True
    return value, False


def from_row(row, file: str = "", line: int = 0) -> tuple[Record | None, str]:
    """Check one decoded row. Returns (record, "") or (None, reason). The reason never contains the row's content."""
    if not isinstance(row, dict):
        return None, "row is not an object"
    for key in REQUIRED:
        if key not in row:
            return None, f"missing field: {key}"
    text = {}
    for key, limit in TEXT_LIMITS.items():
        value = row.get(key, "")
        if value is None:
            value = ""
        if not isinstance(value, str):
            return None, f"field is not text: {key}"
        if len(value) > limit:
            return None, f"field too long: {key}"
        text[key] = value
    ts, assumed = parse_ts(text["ts"])
    if ts is None:
        return None, "ts is not an ISO time"
    pid = row.get("pid")
    if isinstance(pid, bool) or not (pid is None or isinstance(pid, int)):
        return None, "pid is not a number"
    truncated = row.get("truncated", False)
    if not isinstance(truncated, (bool, int)):
        return None, "truncated is not a flag"
    actor = ACTOR_ALIASES.get(text["actor"], text["actor"])
    return Record(record_id=text["record_id"], ts=ts, ts_assumed_utc=assumed, source=text["source"], tool_type=text["tool_type"],
                  actor=actor, parent=text["parent"], command=text["command"], command_sha1=text["command_sha1"],
                  location=text["location"], direction=text["direction"], pid=pid, truncated=bool(truncated),
                  file=file, line=line), ""
