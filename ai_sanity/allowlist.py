"""The local allowlist: findings the owner has reviewed and accepts. It is LOCAL CONFIG (never in git, never in the package).

One entry per line, fields separated by " | ":
    <signature id> | <command sha1 (40 hex) or a script/file name> | <parent program, or - for any> | <reason> | <date added>
Lines starting with # and blank lines are ignored. The reason is required. A suppressed finding is not dropped: the engine reports
it under `suppressed` with the reason, so the list of accepted risks stays visible (and removable).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

SHA1_RX = re.compile(r"^[0-9a-f]{40}$")
DATE_RX = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ID_RX = re.compile(r"^S\d{2,3}$")


@dataclass(frozen=True)
class Entry:
    signature_id: str
    what: str            # a sha1 or a text fragment of the command
    parent: str          # "" = any
    reason: str
    added: str
    line: int

    def covers(self, record) -> bool:
        if SHA1_RX.match(self.what):
            if record.command_sha1.lower() != self.what:
                return False
        elif self.what.lower() not in record.command.lower():
            return False
        return not self.parent or self.parent.lower() in record.parent.lower()


@dataclass
class Allowlist:
    entries: list = field(default_factory=list)
    problems: list = field(default_factory=list)

    @classmethod
    def parse(cls, text: str) -> "Allowlist":
        out = cls()
        for number, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(" | ")]
            if len(parts) != 5:
                out.problems.append(f"line {number}: needs 5 fields separated by ' | '")
            elif not ID_RX.match(parts[0]):
                out.problems.append(f"line {number}: bad signature id")
            elif not parts[1] or len(parts[1]) < 4:
                out.problems.append(f"line {number}: the command match is empty or too short")
            elif not parts[3]:
                out.problems.append(f"line {number}: a reason is required")
            elif not DATE_RX.match(parts[4]):
                out.problems.append(f"line {number}: date must be YYYY-MM-DD")
            else:
                out.entries.append(Entry(parts[0], parts[1], "" if parts[2] == "-" else parts[2], parts[3], parts[4], number))
        return out

    @classmethod
    def load(cls, path) -> "Allowlist":
        try:
            return cls.parse(Path(path).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return cls()
        except (OSError, UnicodeDecodeError) as exc:
            bad = cls()
            bad.problems.append(f"allowlist not readable: {type(exc).__name__}")
            return bad

    def reason_for(self, signature_id: str, records) -> str:
        """The reason of the first entry that covers EVERY row of the finding; "" when not suppressed."""
        for entry in self.entries:
            if entry.signature_id == signature_id and records and all(entry.covers(r) for r in records):
                return entry.reason
        return ""
