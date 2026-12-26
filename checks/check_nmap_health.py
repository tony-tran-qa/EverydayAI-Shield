"""
Check: nmap_health
Reports the verdict of the local Nmap health scan (nmap_health.py in the project root,
the same script the Claude skill `nmap-health-scan` runs): Heartbleed/SSL checks, ports that
are new compared with the approved baseline, and CVE matches.

The scan takes minutes and the engine loops every minute, so this check never scans inline:
it reads the latest result from the log folder and, when that result is older than
min_interval_hours, starts one detached background scan and reports the previous result.
"""

import os
import sys
from pathlib import Path

import port_owner
import review
from engine import CheckResult

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import nmap_health  # noqa: E402

CHECK_ID = "nmap_health"
# New ports that are a known part of Windows. One counts as explained only while the service manager says that the genuine program runs.
EXPLAINED = {"spoolsv@dyn": ("spoolsv.exe", "the print spooler of Windows. Since Windows 11 22H2 it listens on TCP by default "
                             "(learn.microsoft.com, RPC connection updates for print)")}
_open = {"ports": []}                            # new ports that wait for a decision, for the button on the card
WORDS = {"ask": "Do you know this program, and is it all right that it waits for connections?", "accept": "Accept", "refuse": "Leave out", "reason": "Reason (needed):", "accept_needs_reason": True}


def _log_dir(cfg):
    return cfg.get("log_dir") or os.environ.get("NMAP_HEALTH_LOG_DIR") or nmap_health.DEFAULT_LOG_DIR


def _sort(findings, base, owners=None):
    """(what is open, [notes about what is explained], how many were dropped) from the findings of the latest run."""
    owners, left, notes, gone = owners or port_owner.Owners(), [], [], 0
    for x in findings:
        if x.get("severity") == "WARN" and x.get("check") == "baseline":
            program, why = EXPLAINED.get(x.get("port"), ("", ""))
            if not nmap_health.still_new(x, base):
                gone += 1
                continue
            if program and owners.genuine_service(program):
                notes.append(f"[ok] port {x['port']}: {why}. The program file is the one of Windows")
                gone += 1
                continue
        left.append(x)
    return left, notes, gone


def run(config: dict) -> CheckResult:
    cfg = config.get("checks", {}).get(CHECK_ID, {})
    severity = cfg.get("severity", "HIGH")
    log_dir = _log_dir(cfg)
    _open["ports"] = []
    mode = cfg.get("mode", "quick")
    interval = float(cfg.get("min_interval_hours", 24))
    auto_scan = cfg.get("auto_scan", True)

    latest = nmap_health.read_latest(log_dir)
    age = nmap_health.latest_age_hours(latest) if latest else None
    due = latest is None or age is None or age >= interval
    started = False
    if latest is None and (not auto_scan or nmap_health.find_nmap() is None):
        why = "no scan has run yet, and it does not start by itself (auto_scan)" if nmap_health.find_nmap() else "Nmap is not installed"
        return CheckResult(check_id=CHECK_ID, status="SKIP", severity=severity, message=f"Optional: {why}",
                           remediation="It looks at this PC's own ports only. To use it, install Nmap from nmap.org and set checks.nmap_health.auto_scan to true.")
    if due and auto_scan and not nmap_health.scan_running(log_dir):
        try:
            nmap_health.start_background(mode, log_dir)
            started = True
        except Exception as e:  # noqa: BLE001
            return CheckResult(check_id=CHECK_ID, status="ERROR", severity=severity,
                               message="Could not start the Nmap health scan", details=[str(e)])

    if latest is None:
        note = "first scan started in the background" if started else "no scan has run yet (auto_scan is off or one is already running)"
        return CheckResult(check_id=CHECK_ID, status="WARN", severity=severity,
                           message=f"No Nmap health result yet: {note}",
                           remediation=f"Run the Claude skill /nmap-health-scan, or: python nmap_health.py --log-dir \"{log_dir}\"")

    verdict = latest.get("verdict", "INCONCLUSIVE")
    c = dict(latest.get("counts", {}))
    findings, explained, gone = _sort(latest.get("findings", []), nmap_health.load_json(Path(log_dir) / "baseline.json"))
    if gone:
        c["WARN"] = max(0, c.get("WARN", 0) - gone)
        if verdict == "WARN" and not any(x.get("severity") == "WARN" for x in findings):
            verdict = "PASS"
    _open["ports"] = [x["port"] for x in findings if x.get("severity") == "WARN" and x.get("check") == "baseline" and x.get("port")]
    details = [f"Last scan: {latest.get('finished', '?')} (mode {latest.get('mode', '?')}, {age:.1f} h old)" if age is not None
               else f"Last scan: {latest.get('finished', '?')}"]
    if started:
        details.append("A new background scan was started because the last result is older than the interval")
    details += explained
    for x in findings:
        if x.get("severity") != "INFO":
            details.append(f"[{x['severity']}] port {x.get('port') or '-'} {x['check']}: {x['message']}")
    summary = f"{c.get('FAIL', 0)} fail, {c.get('WARN', 0)} warn, {c.get('INCONCLUSIVE', 0)} inconclusive"
    remediation = f"Details and history: {log_dir}." + (' If you know the new port, press "Check and accept".' if _open["ports"] else "")
    if any(x.get("check") == "baseline" and not x.get("port") for x in findings):
        remediation += " After reviewing the open ports, approve them with: python nmap_health.py --approve-baseline"
    if verdict == "PASS":
        return CheckResult(check_id=CHECK_ID, status="PASS", severity=severity,
                           message=f"Nmap health PASS ({summary})", details=details)
    if verdict == "FAIL":
        return CheckResult(check_id=CHECK_ID, status="FAIL", severity=severity,
                           message=f"Nmap health FAIL ({summary})", details=details, remediation=remediation)
    if verdict == "INCONCLUSIVE":
        return CheckResult(check_id=CHECK_ID, status="WARN", severity=severity,
                           message=f"Nmap health INCONCLUSIVE - a required check did not run ({summary})",
                           details=details, remediation=remediation)
    return CheckResult(check_id=CHECK_ID, status="WARN", severity=severity,
                       message=f"Nmap health WARN ({summary})", details=details, remediation=remediation)


# ---- the button on the card

def review_label() -> str:
    return "Check and accept..." if _open["ports"] else ""


def review_items(config: dict) -> list:
    log_dir = _log_dir(config.get("checks", {}).get(CHECK_ID, {}))
    latest = nmap_health.read_latest(log_dir) or {}
    findings, _notes, _gone = _sort(latest.get("findings", []), nmap_health.load_json(Path(log_dir) / "baseline.json"))
    items = []
    for x in findings:
        if x.get("severity") != "WARN" or x.get("check") != "baseline" or not x.get("port"):
            continue
        key = x["port"]
        name = key.removesuffix("@dyn")
        lan = key in latest.get("lan_keys", [])
        items.append(review.Item(key, f"New: {name} waits for connections" if key.endswith("@dyn") else f"New: port {key} is open",
                                 (("Program" if key.endswith("@dyn") else "Port", name), ("Reachable", "from other devices in your network, unless the firewall stops it" if lan else "only from this PC"),
                                  ("Found", str(latest.get("finished", "?")))),
                                 str(x.get("message", "")), "This port is part of the approved list from now on. Any other new port is still reported."))
    return items


def review_accept(config: dict, item, reason: str) -> bool:
    reason = " ".join((reason or "").split())
    if not reason:
        raise review.ReviewError("Type a reason first: a few words are enough.")
    try:
        return nmap_health.accept_port(_log_dir(config.get("checks", {}).get(CHECK_ID, {})), item.key, reason[:300])
    except (OSError, ValueError) as exc:
        raise review.ReviewError(f"The approved list could not be written ({type(exc).__name__}).") from exc
