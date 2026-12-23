"""Optional scan engines: a second opinion on a file from a scanner that is already on the PC. Each engine is a Detector (see detectors.py)
with the optional per-poll hook `begin(events)`; none of them installs, updates or changes anything.

  EShieldOnDemand   eShield On-Demand: scans one downloaded file when it lands, using the Microsoft Defender command-line scanner as its
                     engine (detection only, -DisableRemediation), and turns the answer into a finding. Runs only while Defender is the
                     active antivirus ("auto"), because while another antivirus is primary Defender is in passive mode and Microsoft's pages
                     disagree on whether it scans on demand then.

Everything that touches the PC is injected (`runner`, `locate`, `mode_probe`, `clock`), so the parsing, the budget and the decisions are
tested without Defender. ClamAV and YARA would be two more classes here with the same shape.

Facts used (Microsoft Learn, "Configure and manage Microsoft Defender Antivirus with the MpCmdRun command-line tool"):
  MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation      custom scan of a file or folder, nothing removed
  exit code 0   no malware found, or malware found and remediated
  exit code 2   malware found and not remediated, user action needed, or a scanning error
  the text "Scan finished. Scanning <path> found no threats." for a clean file (Cohesity documentation shows it)
"""
from __future__ import annotations

import os
import re
import subprocess
import time
from collections import OrderedDict

from .enrich import MotwReader
from .model import FileEvent
from .policy import Policy
from .detectors import TYPE_CLASSES, _finding

SCAN_CLASSES = ("executable", "script", "shortcut", "diskimage", "macro_office", "archive")   # what is worth a second opinion
ACTIVE_MODE = "Normal"                       # Get-MpComputerStatus AMRunningMode when Defender is the primary antivirus
MODE_COMMAND = "(Get-MpComputerStatus).AMRunningMode"                                      # fixed text; nothing from the PC goes into it
CLEAN = re.compile(r"found\s+no\s+threats?|no\s+threats?\s+(?:were\s+|was\s+)?found", re.I)
THREAT = re.compile(r"found\s+\d+\s+threats?|threat\s+(?:was\s+)?found|found\s+(?:a\s+)?threat|detected\s+threat|^\s*Threat(?:\s+Name)?\s*:", re.I | re.M)
THREAT_NAME = re.compile(r"^\s*Threat\s*:\s*(.+)$", re.I | re.M)


def parse_scan_output(code, text: str):
    """-> (verdict, threat_name). verdict is 'clean', 'threat' or 'unknown'.

    Exit code 0 is clean (with remediation off nothing can have been "found and remediated"), so it does not depend on the language of the
    text. Exit code 2 alone could be a threat or a scan error: it is a threat only when the text says so, otherwise 'unknown'."""
    text = text or ""
    says_threat, says_clean = bool(THREAT.search(text)), bool(CLEAN.search(text))
    if says_threat and not says_clean:
        m = THREAT_NAME.search(text)
        return "threat", (m.group(1).strip()[:80] if m else "")
    if says_threat and says_clean:
        return "unknown", ""
    if code == 0:
        return "clean", ""
    return "unknown", ""


def _version_key(name: str) -> tuple:
    return tuple(int(p) if p.isdigit() else 0 for p in re.split(r"[.\-]", name))


def locate_mpcmdrun(env=None, listdir=os.listdir, exists=os.path.isfile):
    """-> the path of MpCmdRun.exe or None. The newest copy under ProgramData\\...\\Platform\\<version> wins (that is the one Defender updates);
    %ProgramFiles%\\Windows Defender is the fallback."""
    env = os.environ if env is None else env
    found = []
    base = env.get("ProgramData", "")
    if base:
        platform = os.path.join(base, "Microsoft", "Windows Defender", "Platform")
        try:
            versions = sorted(listdir(platform), key=_version_key, reverse=True)
        except OSError:
            versions = []
        found += [os.path.join(platform, v, "MpCmdRun.exe") for v in versions]
    program = env.get("ProgramFiles", "")
    if program:
        found.append(os.path.join(program, "Windows Defender", "MpCmdRun.exe"))
    return next((p for p in found if exists(p)), None)


def scan_command(exe: str, path: str) -> list:
    """The command line as a list (no shell): the file path is one argument, so a file name cannot add options or commands."""
    return [exe, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"]


def subprocess_runner(run=None):
    """-> runner(argv, timeout) -> (exit_code, text). Any failure to start or finish is (None, '')."""
    def runner(argv, timeout):
        try:
            done = (run or subprocess.run)(argv, capture_output=True, text=True, errors="replace", timeout=timeout)
            return done.returncode, (done.stdout or "") + (done.stderr or "")
        except Exception:
            return None, ""
    return runner


def powershell_mode_probe(run=None, timeout=30.0):
    """-> probe() -> the AMRunningMode text ('Normal', 'Passive', 'SxS Passive Mode', ...) or '' when it cannot be read."""
    def probe():
        try:
            done = (run or subprocess.run)(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", MODE_COMMAND],
                                           capture_output=True, text=True, errors="replace", timeout=timeout)
            return (done.stdout or "").strip().splitlines()[0].strip() if done.returncode == 0 and (done.stdout or "").strip() else ""
        except Exception:
            return ""
    return probe


class EShieldOnDemand:
    """mode: 'auto' (scan only while Defender is the active antivirus), 'always' (also in passive mode, for testing), 'off'."""

    def __init__(self, policy: Policy, runner, locate, mode_probe, mode="auto", max_scans=5, timeout=60.0, total_seconds=150.0,
                 max_file_bytes=256 << 20, allow=None, clock=time.monotonic, max_remembered=500):
        self.policy, self._run, self._locate, self._probe = policy, runner, locate, mode_probe
        self.mode, self.max_scans, self.timeout, self.total = mode, int(max_scans), float(timeout), float(total_seconds)
        self.max_bytes, self.allow, self._clock = int(max_file_bytes), dict(allow or {}), clock
        self.max_remembered = max_remembered
        self._done: OrderedDict = OrderedDict()          # event key -> verdict already obtained
        self._ready = False
        self._exe = None
        self._scans = 0
        self._started = 0.0
        self.last_mode = ""

    def begin(self, events) -> None:
        """Once per poll: reset the budget and decide whether the engine may run (one mode query, only when there is a file worth scanning)."""
        self._scans, self._ready, self._started = 0, False, self._clock()
        if self.mode not in ("auto", "always") or not any(self.wanted(e) for e in events):      # any other value is "off"
            return
        try:
            self._exe = self._locate()
            if not self._exe:
                return
            self.last_mode = "" if self.mode == "always" else str(self._probe() or "")
            self._ready = self.mode == "always" or self.last_mode == ACTIVE_MODE
        except Exception:
            self._ready = False

    def wanted(self, event: FileEvent) -> bool:
        f = event.facts
        if not MotwReader.from_web(f) or event.size > self.max_bytes or f.get("sha256", "") in self.allow:
            return False
        return self.policy.class_of(f.get("ext", "")) in SCAN_CLASSES or f.get("true_type", "") in TYPE_CLASSES

    def inspect(self, event: FileEvent) -> list:
        try:
            return self._inspect(event)
        except Exception:
            return []

    def _inspect(self, event: FileEvent) -> list:
        if not self._ready or not self.wanted(event):
            return []
        if event.key in self._done:
            return self._findings(self._done[event.key])
        if self._scans >= self.max_scans or self._clock() - self._started >= self.total:
            return []
        self._scans += 1
        code, text = self._run(scan_command(self._exe, event.path), self.timeout)
        verdict = parse_scan_output(code, text)          # a run that did not finish has code None: parse gives 'unknown' unless the text names a threat
        self._done[event.key] = verdict
        while len(self._done) > self.max_remembered:
            self._done.popitem(last=False)
        return self._findings(verdict)

    def _findings(self, verdict) -> list:
        kind, name = verdict
        if kind == "threat":
            found = _finding(self.policy, "E01", f"The scanner names it: {name}." if name else "")
        elif kind == "unknown":
            found = _finding(self.policy, "E02")
        else:
            return []
        return [found] if found is not None else []
