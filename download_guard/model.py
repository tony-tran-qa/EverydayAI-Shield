"""Data shapes shared by every part of download_guard. Plain dataclasses, stdlib only, no I/O.

`Verdict.to_record()` is the one place that decides what leaves the pipeline (a store, a log line, a future SQLite row): paths, sizes,
hashes, a web address without its query string, and the findings. File contents never appear. RECORD_VERSION is bumped when the shape
changes, so a reader of old rows (or a new store) knows what it is looking at. Version 2 added `writer` (the program that wrote the web
mark, from Sysmon) and `actions` (what a responder did); a reader of version 1 rows finds neither and treats both as empty.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

RECORD_VERSION = 2
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH")
_SPLIT = re.compile(r"[\\/]")


def rank(severity: str) -> int:
    """Order of a severity name; an unknown name ranks as INFO rather than raising (a bad data file must not stop a scan)."""
    try:
        return SEVERITIES.index(severity)
    except ValueError:
        return 0


def file_name(path: str) -> str:
    """The last part of a Windows or POSIX path, whichever separator it uses (so it behaves the same on every platform)."""
    return _SPLIT.split(str(path or ""))[-1]


def sanitize_url(url, max_len: int = 200) -> str:
    """scheme://host/path only: no user name or password, no query string, no fragment (they carry tokens), cut to max_len."""
    try:
        parts = urlsplit(str(url or "").strip())
        host = parts.hostname or ""
        if not parts.scheme or not host:
            return ""
        port = f":{parts.port}" if parts.port else ""
        host = f"[{host}]" if ":" in host else host              # an IPv6 address needs its brackets back
        return f"{parts.scheme}://{host}{port}{parts.path}"[:max_len]
    except ValueError:
        return ""


@dataclass
class FileEvent:
    """One file the source wants looked at. `facts` is filled by the enrichers (zone_id, host, true_type, sha256, signature ...)."""
    path: str
    size: int
    mtime_ns: int
    facts: dict = field(default_factory=dict)

    @property
    def name(self) -> str:
        return file_name(self.path)

    @property
    def key(self) -> str:
        return f"{self.path.lower()}|{self.size}|{self.mtime_ns}"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    detail: str = ""
    suppresses: bool = False          # an allow-list hit: it silences every other finding on this file


@dataclass
class Verdict:
    event: FileEvent
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)       # enricher / detector problems for this file (never raised)
    actions: list = field(default_factory=list)      # what the responder did, one line each (empty for alert only)

    @property
    def effective(self) -> list:
        quiet = [f for f in self.findings if f.suppresses]
        return quiet if quiet else list(self.findings)

    @property
    def severity(self) -> str:
        found = self.effective
        return max((f.severity for f in found), key=rank) if found else "INFO"

    def to_record(self, ts: str) -> dict:
        f = self.event.facts
        return {
            "v": RECORD_VERSION, "ts": ts, "key": self.event.key, "path": self.event.path, "size": self.event.size,
            "mtime_ns": self.event.mtime_ns, "sha256": f.get("sha256", ""), "severity": self.severity,
            "zone": f.get("zone_id"), "host": f.get("host", ""), "host_url": f.get("host_url", ""), "type": f.get("true_type") or "",
            "signature": f.get("signature", ""), "signer": f.get("signer", ""), "writer": f.get("writer", ""),
            "findings": [{"rule": x.rule_id, "severity": x.severity, "title": x.title, "detail": x.detail} for x in self.effective],
            "errors": list(self.errors), "actions": list(self.actions),
        }
