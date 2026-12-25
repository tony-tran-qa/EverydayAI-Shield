"""
Check: security_baseline
Is this PC protected by something that is actually switched on? Looks at what Windows itself reports, read-only, and does not
depend on which antivirus product you use: it keeps working when a product is installed, replaced or uninstalled (for example
when a trial of a third-party suite ends and Microsoft Defender has to take over again).

FAIL - no antivirus is actively protecting: Microsoft Defender is not the active engine (passive mode, real-time protection off)
       and no other registered product reports real-time protection on.
WARN - protection is on, but one of these is not as it should be:
         * Defender is the active engine and Tamper Protection is off
         * Defender is the active engine and its signatures are older than `max_signature_age_days` (default 3)
         * a registered third-party product reports itself out of date / snoozed / expired (a hint from Windows Security Center)
         * a Windows Firewall profile (Domain, Private, Public) is off and no other firewall is registered as on
PASS - protection is on and the points above are fine. The message names who is protecting (for example "ExampleAV (real-time on);
       Microsoft Defender passive").
SKIP - not Windows.  ERROR - Windows could not be asked (the details name the part that failed; no command text is stored).

How it knows: Microsoft Defender through its own cmdlet (Get-MpComputerStatus, authoritative for Defender), the firewall profiles
through Get-NetFirewallProfile, and every registered product through Windows Security Center (root/SecurityCenter2 AntiVirusProduct
and FirewallProduct). The Security Center "productState" number is only decoded as a hint (bits 0xF000 = real-time: 0 off, 1 on,
2 snoozed, 3 expired; 0x00F0 = signatures: 0 current, 1 out of date). That decoding is community-documented, not an official Microsoft
contract, so a product that reports on through Defender's cmdlet or by its own state both count, and a decoding surprise can at worst
make a product look "unknown" - never turn a real protection off.

Read-only. One hidden PowerShell call per refresh (it reads three Windows interfaces and prints JSON; nothing is changed, nothing is
sent anywhere). The answer is kept in memory for `max_cache_age_seconds` (default 900; 0 = ask on every scan).

Settings (config.json -> checks -> security_baseline): enabled, severity (default HIGH), max_signature_age_days (3),
max_cache_age_seconds (900), query_timeout_seconds (60).
"""

from __future__ import annotations

import os

import windows_answer
from engine import CheckResult

CHECK_ID = "security_baseline"
RUN_LAST = True                                       # slow: the quick checks are shown first
DEFAULTS = {"max_signature_age_days": 3, "max_cache_age_seconds": 900, "query_timeout_seconds": 60}
REALTIME = {0: "off", 1: "on", 2: "snoozed", 3: "expired"}
SIGNATURES = {0: "current", 1: "out of date"}

# One PowerShell call, JSON out. Every section is its own try/catch so one missing interface does not hide the others.
SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$out = [ordered]@{}
try { $m = Get-MpComputerStatus
      $out.defender = [ordered]@{ mode = [string]$m.AMRunningMode; antivirus = [bool]$m.AntivirusEnabled; realtime = [bool]$m.RealTimeProtectionEnabled
                                  tamper = [bool]$m.IsTamperProtected; signature_age = [int]$m.AntivirusSignatureAge; service = [bool]$m.AMServiceEnabled }
} catch { $out.defender = [ordered]@{ error = $_.Exception.GetType().Name } }
try { $out.firewall = @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ name = [string]$_.Name; enabled = ([string]$_.Enabled -eq 'True') } })
} catch { $out.firewall_error = $_.Exception.GetType().Name }
try { $out.products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { [ordered]@{ name = [string]$_.displayName; state = [int64]$_.productState } })
} catch { $out.products_error = $_.Exception.GetType().Name }
try { $out.firewalls = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct | ForEach-Object { [ordered]@{ name = [string]$_.displayName; state = [int64]$_.productState } })
} catch { $out.firewalls_error = $_.Exception.GetType().Name }
$out | ConvertTo-Json -Depth 5 -Compress
"""
WINDOWS = windows_answer.Question(SCRIPT)


# ---- pure rules (no process, no clock): everything the verdict depends on is in the snapshot -------------------------------

def decode_state(state) -> dict:
    """Windows Security Center productState -> {'realtime': off|on|snoozed|expired|unknown, 'signatures': current|out of date|unknown}. A hint."""
    try:
        value = int(state)
    except (TypeError, ValueError):
        return {"realtime": "unknown", "signatures": "unknown"}
    return {"realtime": REALTIME.get((value >> 12) & 0xF, "unknown"), "signatures": SIGNATURES.get((value >> 4) & 0xF, "unknown")}


def is_defender(name: str) -> bool:
    return "defender" in (name or "").lower()



def evaluate(snapshot: dict, max_signature_age_days: int = 3) -> tuple:
    """-> (status, message, details, remediation). `snapshot` is what SCRIPT printed (parsed)."""
    defender = snapshot.get("defender") or {}
    products = [{"name": p.get("name", "?"), **decode_state(p.get("state"))} for p in snapshot.get("products") or []]
    others = [p for p in products if not is_defender(p["name"])]
    firewall = snapshot.get("firewall")
    third_party_on = [p for p in others if p["realtime"] == "on"]
    d_active = windows_answer.defender_active(defender)
    if not defender or "error" in defender:                                   # Defender's own cmdlet could not be read: use what Security Center says about it
        d_active = any(is_defender(p["name"]) and p["realtime"] == "on" for p in products)
    if "defender" not in snapshot or ("error" in defender and not products and firewall is None):
        return "ERROR", "Windows could not be asked about its protection", [f"{k}: {v}" for k, v in snapshot.items() if k.endswith("_error")] or ["no answer"], ""
    if not d_active and not third_party_on:
        why = (f"Defender: mode {defender.get('mode')!r}, real-time {'on' if defender.get('realtime') else 'off'}, antivirus {'on' if defender.get('antivirus') else 'off'}"
               if defender and "error" not in defender else f"Defender could not be read ({defender.get('error', 'no data')})")
        seen = ", ".join(f"{p['name']} (real-time {p['realtime']})" for p in others) or "no other product registered"
        return ("FAIL", "No antivirus is actively protecting this PC",
                [f"[!] {why}", f"[!] Other products: {seen}"],
                "Open Windows Security > Virus & threat protection and turn real-time protection on, or finish installing / repair your antivirus. "
                "If you just uninstalled an antivirus, restart the PC; Defender takes over by itself after a restart.")
    warnings = []
    if d_active and defender and "error" not in defender:                     # (needs Defender's own numbers; not when only Security Center answered)
        if not defender.get("tamper"):
            warnings.append("[~] Defender Tamper Protection is off (malware could switch Defender off)")
        age = defender.get("signature_age")
        if isinstance(age, int) and age > max_signature_age_days:
            warnings.append(f"[~] Defender signatures are {age} day(s) old (limit {max_signature_age_days})")
    for p in others:
        if p["realtime"] in ("snoozed", "expired") or (p["realtime"] == "on" and p["signatures"] == "out of date"):
            warnings.append(f"[~] {p['name']} reports itself as {p['realtime']}{', signatures out of date' if p['signatures'] == 'out of date' else ''} (Security Center hint)")
    other_fw_on = [f for f in snapshot.get("firewalls") or [] if not is_defender(f.get("name", "")) and "windows" not in f.get("name", "").lower()
                   and decode_state(f.get("state"))["realtime"] == "on"]
    if firewall is not None:
        off = [f["name"] for f in firewall if not f.get("enabled")]
        if off and not other_fw_on:
            warnings.append(f"[~] Windows Firewall is off for: {', '.join(off)} (no other firewall is registered as on)")
    who = [f"{p['name']} (real-time {p['realtime']})" for p in third_party_on]
    if d_active:
        who.insert(0, "Microsoft Defender (active)")
    elif defender and "error" not in defender:
        who.append(f"Microsoft Defender {str(defender.get('mode', 'passive')).lower()}")
    fw = ("Windows Firewall on in all profiles" if firewall and all(f.get("enabled") for f in firewall)
          else ("another firewall is on" if other_fw_on else ("firewall state unknown" if firewall is None else "firewall partly off")))
    summary = f"{'; '.join(who)}; {fw}"
    if warnings:
        return "WARN", f"Protection is on, but check: {len(warnings)} item(s)", warnings + [summary], "Open Windows Security and fix the items listed."
    return "PASS", f"Protection active: {summary}", [summary], ""


def run(config: dict) -> CheckResult:
    own = config.get("checks", {}).get(CHECK_ID, {})
    cfg = {**DEFAULTS, **own}
    severity = own.get("severity", "HIGH")
    if os.name != "nt":
        return CheckResult(CHECK_ID, "SKIP", severity, "Not Windows: the Windows security baseline does not apply")
    snap = WINDOWS.answer(cfg)
    if snap is None:
        return CheckResult(CHECK_ID, "ERROR", severity, "Windows could not be asked about its protection (PowerShell gave no usable answer)",
                           ["The query timed out, PowerShell is blocked, or it printed something that is not JSON"])
    status, message, details, remediation = evaluate(snap, int(cfg["max_signature_age_days"]))
    return CheckResult(CHECK_ID, status, severity, message, details, remediation=remediation)
