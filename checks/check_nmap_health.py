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

from engine import CheckResult

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import nmap_health  # noqa: E402

CHECK_ID = "nmap_health"


def run(config: dict) -> CheckResult:
    cfg = config.get("checks", {}).get(CHECK_ID, {})
    severity = cfg.get("severity", "HIGH")
    log_dir = cfg.get("log_dir") or os.environ.get("NMAP_HEALTH_LOG_DIR") or nmap_health.DEFAULT_LOG_DIR
    mode = cfg.get("mode", "quick")
    interval = float(cfg.get("min_interval_hours", 24))
    auto_scan = cfg.get("auto_scan", True)

    latest = nmap_health.read_latest(log_dir)
    age = nmap_health.latest_age_hours(latest) if latest else None
    due = latest is None or age is None or age >= interval
    started = False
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
    c = latest.get("counts", {})
    details = [f"Last scan: {latest.get('finished', '?')} (mode {latest.get('mode', '?')}, {age:.1f} h old)" if age is not None
               else f"Last scan: {latest.get('finished', '?')}"]
    if started:
        details.append("A new background scan was started because the last result is older than the interval")
    for x in latest.get("findings", []):
        if x.get("severity") != "INFO":
            details.append(f"[{x['severity']}] port {x.get('port') or '-'} {x['check']}: {x['message']}")
    summary = f"{c.get('FAIL', 0)} fail, {c.get('WARN', 0)} warn, {c.get('INCONCLUSIVE', 0)} inconclusive"
    remediation = (f"Details and history: {log_dir}. After reviewing the open ports, approve them with: "
                   "python nmap_health.py --approve-baseline")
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