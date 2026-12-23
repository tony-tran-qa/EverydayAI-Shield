"""Optional scan engines: a second opinion on a file from a scanner that is already on the PC. Each engine is a Detector (see detectors.py)
with the optional per-poll hook `begin(events)`; none of them installs, updates or changes anything.

  EShieldOnDemand   eShield On-Demand: scans one downloaded file when it lands, using the Microsoft Defender command-line scanner as its
                     engine (detection only, -DisableRemediation), and turns the answer into a finding. Runs only while Defender is the
                     active antivirus ("auto"), because while another antivirus is primary Defender is in passive mode and Microsoft's pages
                     disagree on whether it scans on demand then.

  ClamAvEngine      ClamAV (clamscan.exe, already installed) on the same kind of file; detection only; off unless switched on.
  YaraEngine        YARA (command-line program, already installed) with a rules file you chose; source rules only; off unless switched on.

The three share one base class (`_BudgetedEngine`): the per-poll budget, the memory of verdicts, the choice of files and "never raises".
Everything that touches the PC is injected (`runner`, `locate`, `mode_probe`, `clock`), so the parsing, the budget and the decisions are
tested without any of the three programs. None of them installs, updates or changes anything.

Facts used (Microsoft Learn, "Configure and manage Microsoft Defender Antivirus with the MpCmdRun command-line tool"):
  MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation      custom scan of a file or folder, nothing removed
  exit code 0   no malware found, or malware found and remediated
  exit code 2   malware found and not remediated, user action needed, or a scanning error
  the text "Scan finished. Scanning <path> found no threats." for a clean file (Cohesity documentation shows it)
"""
from __future__ import annotations

import ntpath
import os
import posixpath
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


class _BudgetedEngine:
    """What every scan engine shares: a per-poll budget (number of scans and seconds), a bounded memory of verdicts so a file is scanned once,
    the choice of files worth a second opinion, and "never raises". A subclass says how to find its program (`_prepare`), how to scan one
    file (`_scan` -> verdict) and what a threat finding says (`_threat_detail`). A verdict is (kind, name): kind is 'clean', 'threat' or
    'unknown'."""
    THREAT_RULE = UNKNOWN_RULE = ""

    def __init__(self, policy: Policy, runner, locate, max_scans=5, timeout=60.0, total_seconds=150.0, max_file_bytes=256 << 20, allow=None,
                 clock=time.monotonic, max_remembered=500):
        self.policy, self._run, self._locate = policy, runner, locate
        self.max_scans, self.timeout, self.total = int(max_scans), float(timeout), float(total_seconds)
        self.max_bytes, self.allow, self._clock = int(max_file_bytes), dict(allow or {}), clock
        self.max_remembered = max_remembered
        self._done: OrderedDict = OrderedDict()          # event key -> verdict already obtained
        self._ready = False
        self._exe = None
        self._scans = 0
        self._started = 0.0
        self.postponed: list = []                        # files this poll had no budget left for; the pipeline brings them back

    def _may_run(self) -> bool:
        raise NotImplementedError

    def _prepare(self) -> bool:
        """Find the program (and anything else needed before the first scan). True when scanning can start."""
        raise NotImplementedError

    def _scan(self, event: FileEvent):
        raise NotImplementedError

    def _threat_detail(self, name: str) -> str:
        return f"The scanner names it: {name}." if name else ""

    def _path_ok(self, path: str) -> bool:
        return True

    def begin(self, events) -> None:
        """Once per poll: reset the budget and decide whether the engine may run (only when there is a file worth scanning)."""
        self._scans, self._ready, self._started, self.postponed = 0, False, self._clock(), []
        if not self._may_run() or not any(self.wanted(e) for e in events):
            return
        try:
            self._ready = bool(self._prepare())
        except Exception:
            self._ready = False

    def wanted(self, event: FileEvent) -> bool:
        f = event.facts
        if not MotwReader.from_web(f) or event.size > self.max_bytes or f.get("sha256", "") in self.allow or not self._path_ok(event.path):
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
            self.postponed.append(event)
            return []
        self._scans += 1
        verdict = self._scan(event)
        self._done[event.key] = verdict
        while len(self._done) > self.max_remembered:
            self._done.popitem(last=False)
        return self._findings(verdict)

    def _findings(self, verdict) -> list:
        kind, name = verdict
        if kind == "threat":
            found = _finding(self.policy, self.THREAT_RULE, self._threat_detail(name))
        elif kind == "unknown":
            found = _finding(self.policy, self.UNKNOWN_RULE)
        else:
            return []
        return [found] if found is not None else []


class EShieldOnDemand(_BudgetedEngine):
    """mode: 'auto' (scan only while Defender is the active antivirus), 'always' (also in passive mode, for testing), 'off'."""
    THREAT_RULE, UNKNOWN_RULE = "E01", "E02"

    def __init__(self, policy: Policy, runner, locate, mode_probe, mode="auto", max_scans=5, timeout=60.0, total_seconds=150.0,
                 max_file_bytes=256 << 20, allow=None, clock=time.monotonic, max_remembered=500):
        super().__init__(policy, runner, locate, max_scans, timeout, total_seconds, max_file_bytes, allow, clock, max_remembered)
        self._probe, self.mode = mode_probe, mode
        self.last_mode = ""

    def _may_run(self) -> bool:
        return self.mode in ("auto", "always")                      # any other value is "off"

    def _prepare(self) -> bool:
        self._exe = self._locate()
        if not self._exe:
            return False
        self.last_mode = "" if self.mode == "always" else str(self._probe() or "")
        return self.mode == "always" or self.last_mode == ACTIVE_MODE

    def _scan(self, event: FileEvent):
        code, text = self._run(scan_command(self._exe, event.path), self.timeout)
        return parse_scan_output(code, text)             # a run that did not finish has code None: parse gives 'unknown' unless the text names a threat


# ---------------------------------------------------------------- ClamAV and YARA: two more engines, each a separate program started with a fixed argument list
# Facts used (ClamAV manual pages, docs.clamav.net / manpages.debian.org; YARA docs, yara.readthedocs.io):
#   clamscan [options] <file>   exit code 0 = no virus found, 1 = virus(es) found, 2 = an error occurred
#   --stdout (messages to standard output), --no-summary, -d FILE/DIR (--database), --fail-if-cvd-older-than=<days> (nonzero exit code when the
#   signature database is older, so an out-of-date database is "could not scan", never "clean")
#   yara [OPTIONS] RULES_FILE TARGET   -w disables warnings; -C would load compiled rules and is NEVER used (compiled rules from a third party
#   can run code, per the YARA documentation); rules are loaded in source form only.
# Not in the sources read: clamscan prints "<path>: <signature name> FOUND" for a hit, and yara prints "<rule identifier> <path>" for a match.
# Both are used here only together with the exit code and are tested with that text; the first real run on the PC confirms them.
FOUND_LINE = re.compile(r"^(?P<path>.+?):\s+(?P<name>\S.*?)\s+FOUND\s*$", re.M)
YARA_LINE = re.compile(r"^(?P<rule>[A-Za-z_][A-Za-z0-9_]*)\s+(?P<path>\S.*?)\s*$", re.M)
MAX_YARA_NAMES = 5


def _is_absolute(path: str) -> bool:
    return bool(path) and (ntpath.isabs(path) or posixpath.isabs(path))


def _first_existing(candidates, exists):
    return next((p for p in candidates if p and exists(p)), None)


def _same_path(a: str, b: str) -> bool:
    return a.replace("/", "\\").rstrip("\\").lower() == b.replace("/", "\\").rstrip("\\").lower()


def parse_clamscan_output(code, text: str, path: str = ""):
    """-> (verdict, name). A hit needs BOTH exit code 1 and a FOUND line; either alone, or a clean exit code with a FOUND line, is 'unknown',
    because a nonzero code is also what an out-of-date database or any other error gives."""
    text = text or ""
    names = [m.group("name") for m in FOUND_LINE.finditer(text) if not path or _same_path(m.group("path"), path)]
    if code == 1 and names:
        return "threat", names[0][:80]
    if code == 0 and not FOUND_LINE.search(text):
        return "clean", ""
    return "unknown", ""


def parse_yara_output(code, text: str, path: str):
    """-> (verdict, 'rule1, rule2'). Exit code 0 with no match lines is clean; a match line must name the scanned file, so error messages
    cannot be mistaken for a match. Any other exit code (or none) is 'unknown'."""
    if code != 0:
        return "unknown", ""
    rules = []
    for m in YARA_LINE.finditer(text or ""):
        if _same_path(m.group("path"), path) and m.group("rule") not in rules:
            rules.append(m.group("rule"))
    if not rules:
        return "clean", ""
    shown = ", ".join(rules[:MAX_YARA_NAMES]) + (f" (+{len(rules) - MAX_YARA_NAMES} more)" if len(rules) > MAX_YARA_NAMES else "")
    return "threat", shown[:120]


def locate_clamscan(configured: str = "", env=None, exists=os.path.isfile):
    """-> the path of clamscan.exe or None. A configured path must be absolute and wins on its own; otherwise only the program folders are
    searched. The PATH variable and the current folder are never searched: a program planted in a download folder must not be started."""
    env = os.environ if env is None else env
    if configured:
        return configured if _is_absolute(configured) and exists(configured) else None
    return _first_existing([os.path.join(env.get(k, ""), "ClamAV", "clamscan.exe") for k in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)")
                            if env.get(k)], exists)


def locate_yara(configured: str = "", env=None, exists=os.path.isfile):
    """-> the path of the YARA command-line program or None. YARA has no installer, so there is no default folder: the path comes from the
    setting, must be absolute, and must exist."""
    return configured if configured and _is_absolute(configured) and exists(configured) else None


def clamscan_command(exe: str, path: str, max_db_age_days: int = 7, database: str = "") -> list:
    """The command line as a list (no shell): the file path is the last argument and only the fixed options come before it."""
    argv = [exe, "--stdout", "--no-summary"]
    if int(max_db_age_days) > 0:
        argv.append(f"--fail-if-cvd-older-than={int(max_db_age_days)}")
    if database:
        argv.append(f"--database={database}")
    return argv + [path]


def yara_command(exe: str, rules_file: str, path: str) -> list:
    return [exe, "-w", rules_file, path]


class ClamAvEngine(_BudgetedEngine):
    """ClamAV (clamscan.exe, a separate program that must already be installed) as a second opinion on a downloaded file. mode: 'auto' or 'off'.
    Every run loads the whole signature database, so the budget per poll is small."""
    THREAT_RULE, UNKNOWN_RULE = "E03", "E04"

    def __init__(self, policy: Policy, runner, locate, mode="auto", max_db_age_days=7, database="", max_scans=2, timeout=120.0, total_seconds=240.0,
                 max_file_bytes=100 << 20, allow=None, clock=time.monotonic, max_remembered=500):
        super().__init__(policy, runner, locate, max_scans, timeout, total_seconds, max_file_bytes, allow, clock, max_remembered)
        self.mode, self.max_db_age_days, self.database = mode, int(max_db_age_days), database

    def _may_run(self) -> bool:
        return self.mode == "auto"

    def _prepare(self) -> bool:
        self._exe = self._locate()
        return bool(self._exe)

    def _path_ok(self, path: str) -> bool:
        return not path.startswith("-")                              # it is the last argument: it must not be readable as an option

    def _scan(self, event: FileEvent):
        code, text = self._run(clamscan_command(self._exe, event.path, self.max_db_age_days, self.database), self.timeout)
        return parse_clamscan_output(code, text, event.path)

    def _threat_detail(self, name: str) -> str:
        return f"ClamAV names it: {name}." if name else ""


class YaraEngine(_BudgetedEngine):
    """YARA (the command-line program, already installed) with a rules file you chose, as a second opinion on a downloaded file.
    mode: 'auto' or 'off'. Rules are read in source form only; compiled rules are never loaded."""
    THREAT_RULE, UNKNOWN_RULE = "E05", "E06"

    def __init__(self, policy: Policy, runner, locate, rules_file, mode="auto", max_scans=5, timeout=30.0, total_seconds=90.0,
                 max_file_bytes=100 << 20, allow=None, clock=time.monotonic, max_remembered=500, rules_exist=os.path.isfile):
        super().__init__(policy, runner, locate, max_scans, timeout, total_seconds, max_file_bytes, allow, clock, max_remembered)
        self.mode, self.rules_file, self._rules_exist = mode, rules_file, rules_exist

    def _may_run(self) -> bool:
        return self.mode == "auto"

    def _prepare(self) -> bool:
        self._exe = self._locate()
        return bool(self._exe) and _is_absolute(self.rules_file) and bool(self._rules_exist(self.rules_file))

    def _path_ok(self, path: str) -> bool:
        return not path.startswith("-")

    def _scan(self, event: FileEvent):
        code, text = self._run(yara_command(self._exe, self.rules_file, event.path), self.timeout)
        return parse_yara_output(code, text, event.path)

    def _threat_detail(self, name: str) -> str:
        return f"Matching YARA rules: {name}." if name else ""
