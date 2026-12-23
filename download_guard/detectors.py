"""Detectors: turn the facts on a FileEvent into Findings. A Detector has `inspect(event) -> list[Finding]` and never raises.

  TypeTriage     the rules in policy.toml (T01-T10, S01-S03): what the file is, whether it is what it says, where it came from, its signature
  LocalHashList  your own lists: known-bad SHA-256 values (D01) and an allow list (D02) that silences a file

Optional engines (eShield On-Demand now, ClamAV and YARA later) are further Detectors in engines.py; see docs/DOWNLOAD_PROTECTION_DESIGN.md.
A Detector may also have `begin(events)`, called once per poll before `inspect`, for a per-poll budget (the pipeline ignores a missing one).
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Protocol

from .enrich import MotwReader, extension
from .model import FileEvent, Finding
from .policy import Policy

RISKY_CLASSES = ("executable", "script", "shortcut", "diskimage", "macro_office")
TYPE_CLASSES = {"executable": ("executable",), "lnk": ("shortcut",), "iso": ("diskimage",)}      # true type -> the policy classes it belongs to


class Detector(Protocol):
    def inspect(self, event: FileEvent) -> list: ...


def _finding(policy: Policy, rule_id: str, detail_extra: str = "", suppresses: bool = False):
    r = policy.rule(rule_id)
    if r is None:
        return None
    detail = " ".join(x for x in (r.detail, detail_extra) if x)
    return Finding(r.rule_id, r.severity, r.title, detail, suppresses)


class TypeTriage:
    def __init__(self, policy: Policy):
        self.policy = policy

    def inspect(self, event: FileEvent) -> list:
        f, p = event.facts, self.policy
        ext, true_type = f.get("ext", ""), f.get("true_type", "")
        cls = p.class_of(ext)
        web = MotwReader.from_web(f)
        marked = f.get("has_mark", False)
        out = []

        def add(rule_id, extra="", **kw):
            found = _finding(p, rule_id, extra, **kw)
            if found is not None:
                out.append(found)

        real_exe = cls == "executable" or true_type == "executable"
        # -- the name lies --
        if f.get("bidi_name"):
            add("T04")
        parts = event.name.lower().rstrip(". ").split(".")
        if len(parts) >= 3 and parts[-2] in p.decoys and p.class_of(parts[-1]) in ("executable", "script", "shortcut"):
            add("T03", f"({parts[-2]}.{parts[-1]})")
        if ext in p.decoys and true_type in TYPE_CLASSES:
            add("T02", f"(named .{ext}, contents are {true_type})")
        # -- where it came from --
        if web:
            if real_exe:
                sig = str(f.get("signature", "")).lower()
                if sig == "valid":
                    add("S03", f"Signed by {f.get('signer', '?')}.")
                elif sig == "notsigned":
                    add("S01")
                elif sig:
                    add("S02", f"(status: {f.get('signature')})")
                else:
                    add("T01")
            if cls == "script":
                add("T05")
            if cls == "shortcut" or true_type == "lnk":
                add("T06")
            if cls == "diskimage" or true_type == "iso":
                add("T07")
            if cls == "macro_office" or (true_type == "ooxml" and f.get("macro")):
                add("T08")
            if f.get("host_is_ip"):
                add("T10", f"({f.get('host')})")
        elif not marked and (cls in RISKY_CLASSES or true_type in TYPE_CLASSES):
            add("T09")
        return out


def load_hash_list(path):
    """-> ({sha256: label}, [problems]). One entry per line: 64 hex characters, optionally followed by a label. '#' starts a comment."""
    entries, problems = {}, []
    if not path:
        return entries, problems
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return entries, [f"hash list unreadable: {type(exc).__name__}"]
    for number, raw in enumerate(lines, 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        digest, _, label = line.partition(" ")
        if re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            entries[digest.lower()] = label.strip()
        else:
            problems.append(f"line {number}: not a SHA-256 value (ignored)")
    return entries, problems


class LocalHashList:
    def __init__(self, policy: Policy, bad=None, allow=None):
        self.policy, self.bad, self.allow = policy, dict(bad or {}), dict(allow or {})

    def inspect(self, event: FileEvent) -> list:
        digest = event.facts.get("sha256", "")
        if not digest:
            return []
        out = []
        if digest in self.allow:
            found = _finding(self.policy, "D02", self.allow[digest], suppresses=True)
        elif digest in self.bad:
            found = _finding(self.policy, "D01", self.bad[digest])
        else:
            return []
        if found is not None:
            out.append(found)
        return out
