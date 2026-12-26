"""Enrichers: add facts to a FileEvent. An Enricher has `begin(events)` (optional batch step) and `enrich(event)`. They only read,
and each one catches its own failures: a file that cannot be read gets a note in `event.facts["errors"]`, never an exception.

  MotwReader        the web mark (NTFS stream Zone.Identifier): zone, where it came from
  TypeSniffer       the real type from the first bytes (and, for zip files, the names inside), versus the extension
  HashEnricher      SHA-256, with a per-file and a per-poll byte budget
  SignatureEnricher Authenticode status for the programs that came from the web (one batched call)
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import subprocess
import json
import os
import zipfile
from typing import Protocol
from urllib.parse import urlsplit

from .model import FileEvent, sanitize_url
from .policy import WEB_ZONES, Policy

BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")


class Enricher(Protocol):
    def begin(self, events: list) -> None: ...
    def enrich(self, event: FileEvent) -> None: ...


def _note(event: FileEvent, text: str) -> None:
    event.facts.setdefault("errors", []).append(text)


def extension(name: str) -> str:
    base = name.rstrip(". ")
    return base.rsplit(".", 1)[-1].lower() if "." in base.lstrip(".") else ""


# ---- the web mark ------------------------------------------------------------------------------------------------------

def parse_zone_identifier(text: str) -> dict:
    """The `[ZoneTransfer]` section: ZoneId, HostUrl, ReferrerUrl. Unknown keys and junk lines are ignored."""
    out: dict = {}
    for line in (text or "").splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key in ("ZoneId", "HostUrl", "ReferrerUrl"):
            out[key] = value.strip()
    return out


def read_zone_stream(path: str):
    """Windows: the text of `<file>:Zone.Identifier`, or None when the file has no mark. Anywhere else: None."""
    if os.name != "nt":
        return None
    try:
        with open(path + ":Zone.Identifier", "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(4096)
    except OSError:
        return None


class MotwReader:
    def __init__(self, read_stream=read_zone_stream):
        self._read = read_stream

    def begin(self, events):
        pass

    def enrich(self, event: FileEvent) -> None:
        f = event.facts
        text = self._read(event.path)
        f["has_mark"] = text is not None
        if text is None:
            return
        parsed = parse_zone_identifier(text)
        try:
            f["zone_id"] = int(parsed.get("ZoneId", ""))
        except ValueError:
            f["zone_id"] = None
        f["host_url"] = sanitize_url(parsed.get("HostUrl", ""))
        f["referrer_url"] = sanitize_url(parsed.get("ReferrerUrl", ""))
        host = urlsplit(f["host_url"]).hostname or ""
        f["host"] = host
        try:
            ipaddress.ip_address(host)
            f["host_is_ip"] = True
        except ValueError:
            f["host_is_ip"] = False

    @staticmethod
    def from_web(facts: dict) -> bool:
        return facts.get("zone_id") in WEB_ZONES


# ---- the real type -----------------------------------------------------------------------------------------------------

MAGIC = (                                   # (offset 0 prefix, type name); longest, most specific first
    (b"MZ", "executable"), (b"\x7fELF", "executable"), (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "lnk"), (b"%PDF-", "pdf"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2"), (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"), (b"\x1f\x8b", "gzip"), (b"MSCF", "cab"), (b"\x89PNG\r\n\x1a\n", "image"), (b"\xff\xd8\xff", "image"), (b"GIF8", "image"),
)
ISO_OFFSET, ISO_TAG = 0x8001, b"CD001"
MAX_ZIP_NAMES = 20000


def sniff(head: bytes, iso_tag: bytes = b"") -> str:
    for prefix, name in MAGIC:
        if head.startswith(prefix):
            return name
    return "iso" if iso_tag == ISO_TAG else ""


def zip_kind(names) -> dict:
    """What the names inside a zip say: an Office file (ooxml), whether it holds macros, a Java archive."""
    lowered = {n.lower() for n in names}
    ooxml = "[content_types].xml" in lowered
    return {"ooxml": ooxml, "macro": any(n.endswith("vbaproject.bin") for n in lowered), "jar": "meta-inf/manifest.mf" in lowered and not ooxml}


class TypeSniffer:
    def __init__(self, open_file=lambda p: open(p, "rb"), max_zip_bytes=256 << 20):
        self._open, self.max_zip = open_file, max_zip_bytes

    def begin(self, events):
        pass

    def enrich(self, event: FileEvent) -> None:
        f = event.facts
        f["ext"] = extension(event.name)
        f["bidi_name"] = bool(BIDI.search(event.name))
        f["true_type"], f["macro"] = "", False
        try:
            with self._open(event.path) as fh:
                head = fh.read(16)
                iso = b""
                if event.size > ISO_OFFSET + 5:
                    fh.seek(ISO_OFFSET)
                    iso = fh.read(5)
                kind = sniff(head, iso)
                if kind == "zip" and event.size <= self.max_zip:          # a huge archive is not opened: its name list alone could be large
                    fh.seek(0)
                    try:
                        with zipfile.ZipFile(fh) as z:
                            names = z.namelist()[:MAX_ZIP_NAMES]
                        info = zip_kind(names)
                        f["macro"] = info["macro"]
                        kind = "ooxml" if info["ooxml"] else "jar" if info["jar"] else "zip"
                    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError):
                        pass
                f["true_type"] = kind
        except OSError as exc:
            _note(event, f"type: cannot read ({type(exc).__name__})")


# ---- the hash ----------------------------------------------------------------------------------------------------------

class HashEnricher:
    def __init__(self, max_file_bytes=128 << 20, max_run_bytes=256 << 20, open_file=lambda p: open(p, "rb")):
        self.max_file, self.max_run, self._open = max_file_bytes, max_run_bytes, open_file
        self._used = 0

    def begin(self, events):
        self._used = 0

    def enrich(self, event: FileEvent) -> None:
        f = event.facts
        if event.size > self.max_file:
            f["hash_skipped"] = "file too large"
            return
        if self._used + event.size > self.max_run:
            f["hash_skipped"] = "scan budget used"
            return
        h = hashlib.sha256()
        try:
            with self._open(event.path) as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
        except OSError as exc:
            _note(event, f"hash: cannot read ({type(exc).__name__})")
            return
        self._used += event.size
        f["sha256"] = h.hexdigest()


# ---- the signature -----------------------------------------------------------------------------------------------------

SIGNATURE_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$rows = @()
foreach ($p in ($env:DG_PATHS -split "`n")) {
  if (-not $p) { continue }
  $s = Get-AuthenticodeSignature -LiteralPath $p
  $rows += [ordered]@{ path = $p; status = [string]$s.Status; signer = $(if ($s.SignerCertificate) { [string]$s.SignerCertificate.Subject } else { '' }) }
}
ConvertTo-Json -Compress -InputObject @($rows)
"""


def powershell_verifier(timeout=60.0, run=None):
    """-> verify(paths) -> {path: (status, signer)}. One hidden PowerShell call for the whole batch; the paths travel in an environment
    variable (not in the command text), nothing is changed. A failure gives {} (the files then simply have no signature fact)."""
    def verify(paths):
        runner = run or subprocess.run
        env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
        env["DG_PATHS"] = "\n".join(paths)
        try:
            done = runner(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", SIGNATURE_SCRIPT], capture_output=True, text=True,
                          errors="replace", timeout=timeout, env=env)
            text = getattr(done, "stdout", "") or ""
            rows = json.loads(text[text.find("["):] if "[" in text else "[]")
        except Exception:
            return {}
        return {r["path"]: (str(r.get("status", "")), str(r.get("signer", ""))) for r in rows if isinstance(r, dict) and r.get("path")}
    return verify


class SignatureEnricher:
    """Checks the signature of programs that came from the web, in one batch. `wanted(event)` says which; `max_batch` bounds the work."""
    def __init__(self, policy: Policy, verifier, max_batch=20):
        self.policy, self._verify, self.max_batch = policy, verifier, max_batch
        self._results: dict = {}

    def wanted(self, event: FileEvent) -> bool:
        f = event.facts
        return MotwReader.from_web(f) and (self.policy.class_of(f.get("ext", "")) == "executable" or f.get("true_type") == "executable")

    def begin(self, events):
        todo = [e.path for e in events if self.wanted(e)][: self.max_batch]
        self._results = self._verify(todo) if todo else {}

    def enrich(self, event: FileEvent) -> None:
        got = self._results.get(event.path)
        if got is not None:
            event.facts["signature"], event.facts["signer"] = got
