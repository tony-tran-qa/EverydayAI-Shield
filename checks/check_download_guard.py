"""
Check: download_guard
A read-only tripwire for what landed in your download folders. It does not block anything (your antivirus does that, before the file
lands); it looks at new files afterwards and says what looks wrong. Off by default: it reads the folders you name, so turn it on yourself
(config.local.json -> checks -> download_guard -> enabled).

For every new or changed file in the watched folders it reads: the web mark Windows or the browser wrote (stream Zone.Identifier: which
zone, which site; the address is stored without its query string), the real type from the first bytes (and the names inside a zip), the
SHA-256, and, for programs that came from the web, the publisher signature (one hidden PowerShell call for the whole batch). It never
changes, moves or deletes a file and never sends anything anywhere.

FAIL - a HIGH finding in the last `alert_hours`: a program that is not what its name says (invoice.pdf.exe, a document that is really a
       program), a hidden direction character in a name, a program whose signature is broken or not trusted, a hash on your bad list.
WARN - a MEDIUM finding: an unsigned program, a script, shortcut, disk image or macro document from the web, a download from a bare IP address, or a
       problem in a data file (policy, hash list) that stopped a rule from loading.
PASS - nothing above. LOW notes (a risky type without a web mark) are listed but do not change the status.
SKIP - not Windows (the web mark is an NTFS stream).  ERROR - the guard could not be built or run.

The rules are data (download_guard/policy.toml); switch one off or change its severity in config.local.json -> download_guard -> policy:
{"rules": {"T05": {"enabled": false}}}. Your own lists: bad_hashes_file (known-bad SHA-256, FAIL) and allow_hashes_file (silences a file).

Settings (config.json -> checks -> download_guard): enabled, severity (default HIGH), folders (default: the Downloads folder of the current user),
depth (1), max_files (200 per scan), max_age_days (14), settle_seconds (10), max_hash_mb_per_scan (256), max_hash_file_mb (128),
check_signatures (true), signature_batch (20), signature_timeout_seconds (60), alert_hours (48), store_path (logs/download_guard.jsonl),
store_max_mb (5), store_backups (5), bad_hashes_file, allow_hashes_file, policy.
eShield On-Demand (a scan of each new web-marked program, archive or script with the Microsoft Defender command-line scanner, detection only, nothing
removed): on_demand_scan ("auto" = only while Defender is the active antivirus, "always" = also in passive mode, "off"), on_demand_max_scans (5 per poll),
on_demand_timeout_seconds (60 per file), on_demand_total_seconds (150 per poll), on_demand_max_file_mb (256). The tray menu has a tick item for it.
Two more engines, both OFF unless you switch them on, both a separate program that must already be installed (Shield installs nothing):
ClamAV: clamav_scan ("off" or "auto"), clamav_path (full path of clamscan.exe; empty = the ClamAV folder under Program Files), clamav_database (folder of the
signature database; empty = ClamAV's own default), clamav_max_db_age_days (7: an older database makes the scan fail, never pass), clamav_max_scans (2 per poll),
clamav_timeout_seconds (120 per file), clamav_total_seconds (240 per poll), clamav_max_file_mb (100). Every run loads the whole signature database.
YARA: yara_scan ("off" or "auto"), yara_path (full path of the yara command-line program; there is no default folder), yara_rules_file (one rules file in
source form; compiled rules are never loaded; a relative path is relative to the Shield folder), yara_max_scans (5), yara_timeout_seconds (30),
yara_total_seconds (90), yara_max_file_mb (100). A setting that is on but whose program or rules file cannot be found is reported as a WARN problem.

Sysmon source (OFF unless switched on; needs Sysmon installed with a FileCreateStreamHash rule for Zone.Identifier, see sysmon/sysmon-config-v3.xml in
EverydayAI-Handler, and an account allowed to read the Sysmon log): sysmon_source ("off" or "auto"), sysmon_max_events (200 per poll),
sysmon_lookback_minutes (60, first poll only), sysmon_timeout_seconds (20). It adds which program wrote the web mark and the address in it ("writer" on the
record); a problem reading the log is a WARN line, never a stop.
Quarantine (OFF unless switched on in config.local.json): quarantine ("off" or "on"), quarantine_dir (default logs/quarantine under the Shield folder),
quarantine_min_severity ("HIGH", or "MEDIUM": broad, it includes every program
downloaded from the web), quarantine_max_per_hour (20). A flagged file in a watched folder is MOVED (never deleted, never overwritten)
into that folder with a .quarantine ending, a JSON note beside it, and a restore command on the record and in the details. A file that changed since it was looked at,
or sits outside the watched folders, is left alone.

Growth: the store holds only flagged files, about 0.5 KB each, rotated at store_max_mb with store_backups old files (about 30 MB at most).
Work per scan is bounded by max_files, max_hash_mb_per_scan and signature_batch, and a file is looked at once unless it changes.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta
from pathlib import Path

import download_guard as dg
from download_guard.model import file_name, rank
from engine import CheckResult
from process_utils import run_hidden

CHECK_ID = "download_guard"
RUN_LAST = True                                       # slow: the quick checks are shown first
TIME_LIMIT_SECONDS = 900                           # its scan engines have their own budgets, which together exceed the usual limit
BASE_DIR = Path(__file__).resolve().parent.parent
IS_WINDOWS = os.name == "nt"                       # a module flag, so tests can switch it without touching os.name
DEFAULTS = {
    "folders": [], "depth": 1, "max_files": 200, "max_age_days": 14, "settle_seconds": 10, "max_hash_mb_per_scan": 256, "max_hash_file_mb": 128,
    "check_signatures": True, "signature_batch": 20, "signature_timeout_seconds": 60, "alert_hours": 48,
    "on_demand_scan": "auto", "on_demand_max_scans": 5, "on_demand_timeout_seconds": 60, "on_demand_total_seconds": 150, "on_demand_max_file_mb": 256,
    "clamav_scan": "off", "clamav_path": "", "clamav_database": "", "clamav_max_db_age_days": 7, "clamav_max_scans": 2, "clamav_timeout_seconds": 120,
    "clamav_total_seconds": 240, "clamav_max_file_mb": 100,
    "yara_scan": "off", "yara_path": "", "yara_rules_file": "", "yara_max_scans": 5, "yara_timeout_seconds": 30, "yara_total_seconds": 90,
    "yara_max_file_mb": 100,
    "sysmon_source": "off", "sysmon_max_events": 200, "sysmon_lookback_minutes": 60, "sysmon_timeout_seconds": 20,
    "quarantine": "off", "quarantine_dir": "logs/quarantine", "quarantine_min_severity": "HIGH", "quarantine_max_per_hour": 20,
    "store_path": "logs/download_guard.jsonl", "store_max_mb": 5, "store_backups": 5, "bad_hashes_file": "", "allow_hashes_file": "", "policy": {},
}
REMEDIATION = ("Do not open the flagged file. If you did not expect it, delete it and check the site it came from; if you did, scan it with your "
               "antivirus first. [!] lines are the ones to deal with first. A file marked [moved to quarantine] was moved, not deleted: the restore line under "
               "the list puts it back.")
_state: dict = {"fingerprint": None, "pipeline": None, "store": None, "policy": None, "problems": [], "checked": 0}
_now = datetime.now


def resolve(path, base=BASE_DIR) -> Path:
    p = Path(os.path.expandvars(str(path)))
    return p if p.is_absolute() else base / p


def build(cfg: dict, env=None, verifier=None, base=BASE_DIR):
    """The pipeline for these settings. Every part is made here from settings, so changing a setting changes one line, not the engine."""
    policy = dg.load_policy(overrides=cfg["policy"])
    problems = list(policy.problems)
    bad, allow = {}, {}
    for key, target in (("bad_hashes_file", bad), ("allow_hashes_file", allow)):
        if cfg[key]:
            entries, issues = dg.load_hash_list(resolve(cfg[key], base))
            target.update(entries)
            problems += [f"{key}: {i}" for i in issues]
    folders = [str(resolve(f, base)) for f in cfg["folders"]] or dg.default_folders(env)
    source = dg.FolderSource(folders, partial=policy.partial, depth=int(cfg["depth"]), max_files=int(cfg["max_files"]),
                             max_age_days=float(cfg["max_age_days"]), settle_seconds=float(cfg["settle_seconds"]))
    if cfg["sysmon_source"] == "auto":
        source = dg.CompositeSource([source, dg.SysmonSource(
            dg.subprocess_runner(run_hidden), folders=folders, max_events=int(cfg["sysmon_max_events"]),
            lookback_minutes=float(cfg["sysmon_lookback_minutes"]), timeout=float(cfg["sysmon_timeout_seconds"]),
            settle_seconds=float(cfg["settle_seconds"]), max_age_days=float(cfg["max_age_days"]))])
    enrichers = [dg.MotwReader(), dg.TypeSniffer(), dg.HashEnricher(int(cfg["max_hash_file_mb"]) << 20, int(cfg["max_hash_mb_per_scan"]) << 20)]
    if cfg["check_signatures"]:
        verify = verifier or dg.powershell_verifier(float(cfg["signature_timeout_seconds"]), run=run_hidden)
        enrichers.append(dg.SignatureEnricher(policy, verify, int(cfg["signature_batch"])))
    store = dg.JsonlStore(resolve(cfg["store_path"], base), int(float(cfg["store_max_mb"]) * (1 << 20)), int(cfg["store_backups"]))
    detectors = [dg.TypeTriage(policy), dg.LocalHashList(policy, bad, allow)]
    if cfg["on_demand_scan"] in ("auto", "always"):
        detectors.append(dg.EShieldOnDemand(
            policy, dg.subprocess_runner(run_hidden), lambda: dg.locate_mpcmdrun(env), dg.powershell_mode_probe(run_hidden), mode=cfg["on_demand_scan"],
            max_scans=int(cfg["on_demand_max_scans"]), timeout=float(cfg["on_demand_timeout_seconds"]), total_seconds=float(cfg["on_demand_total_seconds"]),
            max_file_bytes=int(cfg["on_demand_max_file_mb"]) << 20, allow=allow))
    if cfg["clamav_scan"] == "auto":
        clam_exe = lambda: dg.locate_clamscan(cfg["clamav_path"], env)                                              # noqa: E731
        detectors.append(dg.ClamAvEngine(
            policy, dg.subprocess_runner(run_hidden), clam_exe, mode="auto", max_db_age_days=int(cfg["clamav_max_db_age_days"]),
            database=str(resolve(cfg["clamav_database"], base)) if cfg["clamav_database"] else "", max_scans=int(cfg["clamav_max_scans"]),
            timeout=float(cfg["clamav_timeout_seconds"]), total_seconds=float(cfg["clamav_total_seconds"]),
            max_file_bytes=int(cfg["clamav_max_file_mb"]) << 20, allow=allow))
        if clam_exe() is None:
            problems.append("clamav_scan is on but clamscan.exe was not found (set clamav_path to its full path)")
    if cfg["yara_scan"] == "auto":
        yara_exe = lambda: dg.locate_yara(cfg["yara_path"], env)                                                    # noqa: E731
        rules = str(resolve(cfg["yara_rules_file"], base)) if cfg["yara_rules_file"] else ""
        detectors.append(dg.YaraEngine(
            policy, dg.subprocess_runner(run_hidden), yara_exe, rules, mode="auto", max_scans=int(cfg["yara_max_scans"]),
            timeout=float(cfg["yara_timeout_seconds"]), total_seconds=float(cfg["yara_total_seconds"]),
            max_file_bytes=int(cfg["yara_max_file_mb"]) << 20, allow=allow))
        if yara_exe() is None:
            problems.append("yara_scan is on but the YARA program was not found (set yara_path to its full path)")
        if not rules or not os.path.isfile(rules):
            problems.append("yara_scan is on but the rules file was not found (set yara_rules_file)")
    responder = dg.AlertOnly()
    if cfg["quarantine"] == "on":
        min_severity = cfg["quarantine_min_severity"] if cfg["quarantine_min_severity"] in ("MEDIUM", "HIGH") else "HIGH"
        if min_severity != cfg["quarantine_min_severity"]:
            problems.append("quarantine_min_severity must be HIGH or MEDIUM; HIGH is used")
        responder = dg.Quarantine(resolve(cfg["quarantine_dir"], base), folders, min_severity=min_severity,
                                  max_per_hour=int(cfg["quarantine_max_per_hour"]), clock=_now)
    pipeline = dg.Pipeline(source, enrichers, detectors, responder, store, clock=_now)
    return pipeline, store, policy, problems, folders


def pipeline_for(cfg: dict):
    """One pipeline per set of settings, kept between scans (it remembers which files it has already looked at)."""
    fingerprint = json.dumps(cfg, sort_keys=True, default=str)
    if _state["fingerprint"] != fingerprint or _state["pipeline"] is None:
        pipeline, store, policy, problems, folders = build(cfg)
        _state.update(fingerprint=fingerprint, pipeline=pipeline, store=store, policy=policy, problems=problems, folders=folders, checked=0)
    return _state["pipeline"], _state["store"], _state["policy"]


def active_records(store, hours: float, now) -> list:
    cutoff = (now - timedelta(hours=hours)).isoformat(timespec="seconds")
    newest = {r.get("key", n): r for n, r in enumerate(store.recent(1000))}          # a file scanned later has a second, fuller record
    return [r for r in newest.values() if str(r.get("ts", "")) >= cutoff and rank(r.get("severity", "INFO")) >= rank("LOW")]


def describe(record: dict) -> str:
    names = ", ".join(f["title"] for f in record.get("findings", []) if rank(f.get("severity", "INFO")) >= rank("LOW")) or "noted"
    where = f" from {record['host']}" if record.get("host") else ""
    by = f" (written by {record['writer']})" if record.get("writer") else ""
    moved = " [moved to quarantine]" if any(str(a).startswith("quarantined ") for a in record.get("actions", [])) else ""
    return f"{file_name(record['path']) if record.get('path') else '?'}: {names}{where}{by}{moved} - {record.get('path', '')}"


def restore_lines(records: list) -> list:
    """The restore commands of quarantined files, one line each, so the way back is in front of the person who reads the alert."""
    return [f"    {a}" for r in records for a in r.get("actions", []) if str(a).startswith("restore: ")]


def evaluate(records: list, problems: list, folders_missing: list) -> tuple:
    """-> (status, message, details). Pure: the verdict depends only on the records, the data-file problems and the missing folders."""
    high = [r for r in records if r["severity"] == "HIGH"]
    medium = [r for r in records if r["severity"] == "MEDIUM"]
    low = [r for r in records if r["severity"] == "LOW"]
    details = [f"[!] {describe(r)}" for r in high] + [f"[~] {describe(r)}" for r in medium] + [f"[~] {p}" for p in problems]
    details += [f"[~] folder not found: {f}" for f in folders_missing] + [f"note: {describe(r)}" for r in low]
    details += restore_lines(high + medium)
    if high:
        return "FAIL", f"{len(high)} download(s) look dangerous", details
    if medium or problems:
        return "WARN", f"{len(medium)} download(s) to look at" + (f", {len(problems)} data-file problem(s)" if problems else ""), details
    if folders_missing:
        return "WARN", "A watched folder was not found", details
    return "PASS", "Downloads look normal", details


def run(config: dict) -> CheckResult:
    own = config.get("checks", {}).get(CHECK_ID, {})
    cfg = {**DEFAULTS, **own}
    severity = own.get("severity", "HIGH")
    if not IS_WINDOWS:
        return CheckResult(CHECK_ID, "SKIP", severity, "Not Windows: the web mark on downloads is an NTFS feature")
    try:
        pipeline, store, _policy = pipeline_for(cfg)
        verdicts = pipeline.run_once()
        _state["checked"] += len(verdicts)
        now = _now()
        records = active_records(store, float(cfg["alert_hours"]), now)
    except Exception as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"The download guard could not run ({type(exc).__name__})", [])
    missing = [f for f in _state.get("folders", []) if not os.path.isdir(f)]
    live = getattr(pipeline.source, "problems", None)
    status, message, details = evaluate(records, list(_state["problems"]) + (list(live()) if live else []), missing)
    errors = sum(len(v.errors) for v in verdicts) + pipeline.store_errors
    tail = f"{_state['checked']} file(s) checked since start" + (f", {errors} read problem(s)" if errors else "")
    if pipeline.waiting:
        tail += f", {pipeline.waiting} waiting for a scan engine"
    if pipeline.dropped:
        tail += f", {pipeline.dropped} not scanned (waiting list full)"
    details.append(tail)
    return CheckResult(CHECK_ID, status, severity, f"{message} ({tail})" if status == "PASS" else message, details,
                       remediation=REMEDIATION if status in ("FAIL", "WARN") else "")
