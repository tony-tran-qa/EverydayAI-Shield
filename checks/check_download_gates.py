"""
Check: download_gates
Are the Windows protections that stop a bad download or email attachment switched on? Read-only. It does not scan files and it does
not change any setting; it reads what Windows reports and tells you which gate is open and the command you would run yourself.
(Design: docs/DOWNLOAD_PROTECTION_DESIGN.md, phase 1.)

Two groups of gates:

 1. Windows itself, whatever antivirus is installed
      * Mark of the Web: the policy "Do not preserve zone information in file attachments" (HKCU ...\\Policies\\Attachments,
        SaveZoneInformation = 1) stops Windows from tagging attachments, and SmartScreen, Office and antivirus products rely on that tag.
      * SmartScreen app reputation switched off (Explorer SmartScreenEnabled = Off, or policy EnableSmartScreen = 0).
 2. Microsoft Defender's download settings. They only count while Defender is the ACTIVE engine. While another antivirus is the
    active one (Defender in passive mode) they are listed as "not enforced now", so you can see what will apply
    when Defender takes over, and they do not raise a warning.
      * cloud protection (MAPSReporting) off, sample submission set to "always prompt" or "never send", or block at first sight off:
        a never-seen executable from the Internet is not held for a cloud check.
      * scanning of downloaded files and attachments off (DisableIOAVProtection), behaviour monitoring or script scanning off.
      * attack surface reduction (ASR) rules for email executables, downloaded scripts, unproven executables, obfuscated scripts and
        Office-created executables. Default: listed as notes only. Set `require_asr` true to warn when one is not in Block or Warn mode.
        ASR works only with Defender as the antivirus.

PASS - every gate that applies is on (notes may list ASR rules that are off or in audit mode).
WARN - a gate above is open. `[!]` marks the Mark-of-the-Web policy, `[~]` the rest.
SKIP - not Windows.  ERROR - Windows could not be asked.

How it knows: Get-MpPreference and Get-MpComputerStatus (Defender's own cmdlets), plus four registry values read with Get-ItemProperty.
One hidden PowerShell call per refresh; the command text is fixed and nothing from this PC goes into it. Nothing is sent anywhere. The
answer is kept in memory for `max_cache_age_seconds` (default 900).

Facts the rules rest on (Microsoft Learn unless noted): ASR rule modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn; block at first sight
needs cloud protection and real-time protection and does not work when sample submission is "never send"; SaveZoneInformation 1 prevents
the Mark of the Web, 2 or absent keeps it. The SmartScreenEnabled registry value is documented only in community sources: only "Off" is treated
as a finding, any other text is shown as it is.

Settings (config.json -> checks -> download_gates): enabled, severity (MEDIUM), require_asr (false), asr_rules (list of rule GUIDs,
default five), max_cache_age_seconds (900), query_timeout_seconds (60).
"""

from __future__ import annotations

import json
import os
import time

from engine import CheckResult
from process_utils import run_hidden

CHECK_ID = "download_gates"
DEFAULT_ASR = [
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",     # Block executable content from email client and webmail
    "d3e037e1-3eb8-44c8-a917-57927947596d",     # Block JavaScript or VBScript from launching downloaded executable content
    "01443614-cd74-433a-b99e-2ecdc07bfc25",     # Block executable files from running unless they meet a prevalence, age, or trusted list criterion
    "5beb7efe-fd9a-4556-801d-275e5ffc04cc",     # Block execution of potentially obfuscated scripts
    "3b576869-a4ec-4529-8536-b80a7769e899",     # Block Office applications from creating executable content
]
ASR_NAMES = {
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "Block executable content from email client and webmail",
    "d3e037e1-3eb8-44c8-a917-57927947596d": "Block JavaScript or VBScript from launching downloaded executable content",
    "01443614-cd74-433a-b99e-2ecdc07bfc25": "Block executable files from running unless they meet a prevalence, age, or trusted list criterion",
    "5beb7efe-fd9a-4556-801d-275e5ffc04cc": "Block execution of potentially obfuscated scripts",
    "3b576869-a4ec-4529-8536-b80a7769e899": "Block Office applications from creating executable content",
}
ASR_MODES = {0: "off", 1: "block", 2: "audit", 5: "not configured", 6: "warn"}
ASR_ON = (1, 6)                                  # block, warn
DEFAULTS = {"require_asr": False, "asr_rules": DEFAULT_ASR, "max_cache_age_seconds": 900, "query_timeout_seconds": 60}
PASSIVE_MODES = ("passive", "edr block")
IS_WINDOWS = os.name == "nt"                       # a module flag, so tests can switch it without touching os.name
_cache: dict = {"at": None, "snapshot": None}

SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$out = [ordered]@{}
try { $m = Get-MpComputerStatus
      $out.defender = [ordered]@{ mode = [string]$m.AMRunningMode; antivirus = [bool]$m.AntivirusEnabled; realtime = [bool]$m.RealTimeProtectionEnabled }
} catch { $out.defender = [ordered]@{ error = $_.Exception.GetType().Name } }
try { $p = Get-MpPreference
      $out.prefs = [ordered]@{ maps = [int]$p.MAPSReporting; consent = [int]$p.SubmitSamplesConsent; bafs_off = [bool]$p.DisableBlockAtFirstSeen
                               ioav_off = [bool]$p.DisableIOAVProtection; behavior_off = [bool]$p.DisableBehaviorMonitoring; script_off = [bool]$p.DisableScriptScanning
                               asr_ids = @($p.AttackSurfaceReductionRules_Ids | ForEach-Object { [string]$_ }); asr_actions = @($p.AttackSurfaceReductionRules_Actions | ForEach-Object { [int]$_ }) }
} catch { $out.prefs = [ordered]@{ error = $_.Exception.GetType().Name } }
function Get-RegValue($path, $name) { try { (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { $null } }
$out.windows = [ordered]@{
  save_zone = Get-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments' 'SaveZoneInformation'
  smartscreen = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
  smartscreen_policy = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen' }
$out | ConvertTo-Json -Depth 5 -Compress
"""


# ---- pure rules -------------------------------------------------------------------------------------------------------------

def defender_active(d: dict) -> bool:
    """Defender is the engine that blocks: antivirus on, real-time on, not in a passive mode."""
    if not d or "error" in d:
        return False
    mode = str(d.get("mode", "")).lower()
    return bool(d.get("antivirus")) and bool(d.get("realtime")) and not any(p in mode for p in PASSIVE_MODES)


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def asr_states(prefs: dict) -> dict:
    """{rule guid (lower case): mode number}. The two lists from Get-MpPreference line up by position; a scalar (one rule) counts as a list of one."""
    ids, actions = prefs.get("asr_ids") or [], prefs.get("asr_actions") or []
    ids = [ids] if isinstance(ids, str) else list(ids)
    actions = [actions] if isinstance(actions, (int, str)) else list(actions)
    return {str(i).lower(): _int(a) for i, a in zip(ids, actions)}


def windows_gates(win: dict) -> list:
    """Findings that do not depend on the antivirus product."""
    out = []
    if _int(win.get("save_zone")) == 1:
        out.append("[!] Windows is set NOT to mark attachments with their origin (Attachments policy SaveZoneInformation = 1): "
                   "SmartScreen, Office and antivirus products rely on that Mark of the Web")
    shown = str(win.get("smartscreen") or "")
    if shown.strip().lower() == "off" or _int(win.get("smartscreen_policy")) == 0:
        out.append("[~] SmartScreen app reputation is switched off (the check for unknown downloaded programs)")
    return out


def defender_gates(prefs: dict, require_asr: bool, asr_rules) -> tuple:
    """-> (warnings, notes) for Defender's own settings, assuming Defender is the active engine."""
    warns, notes = [], []
    if "error" in prefs:
        return [], [f"Defender's settings could not be read ({prefs['error']})"]
    maps, consent = _int(prefs.get("maps")), _int(prefs.get("consent"))
    if maps == 0:
        warns.append("[~] Defender cloud protection is off: a never-seen executable from the Internet is not checked with the cloud (block at first sight needs it)")
    if consent in (0, 2):
        warns.append(f"[~] Defender sample submission is '{'always prompt' if consent == 0 else 'never send'}': block at first sight does not work in this state")
    if prefs.get("bafs_off"):
        warns.append("[~] Defender block at first sight is switched off")
    if prefs.get("ioav_off"):
        warns.append("[~] Defender does not scan downloaded files and attachments (DisableIOAVProtection)")
    if prefs.get("behavior_off"):
        warns.append("[~] Defender behaviour monitoring is off")
    if prefs.get("script_off"):
        warns.append("[~] Defender script scanning is off")
    states = asr_states(prefs)
    ready, lines = 0, []
    for guid in asr_rules:
        mode = states.get(str(guid).lower())
        name = ASR_NAMES.get(str(guid).lower(), str(guid))
        label = ASR_MODES.get(mode, "not configured")
        if mode in ASR_ON:
            ready += 1
        elif require_asr:
            warns.append(f"[~] ASR rule is {label}: {name}")
        else:
            lines.append(f"ASR rule is {label}: {name}")
    notes.append(f"ASR rules in block or warn mode: {ready} of {len(list(asr_rules))}")
    notes.extend(lines)
    return warns, notes


def evaluate(snapshot: dict, require_asr: bool = False, asr_rules=None) -> tuple:
    """-> (status, message, details, remediation)."""
    asr_rules = list(DEFAULT_ASR if asr_rules is None else asr_rules)
    if not isinstance(snapshot.get("windows"), dict):
        return "ERROR", "Windows could not be asked about its download protections", ["no answer"], ""
    defender, prefs = snapshot.get("defender") or {}, snapshot.get("prefs") or {}
    active = defender_active(defender)
    warns = windows_gates(snapshot["windows"])
    notes = []
    if active:
        w, n = defender_gates(prefs, require_asr, asr_rules)
        warns += w
        notes += n
    else:
        who = f"mode {defender.get('mode')!r}" if defender and "error" not in defender else "state unknown"
        notes.append(f"Microsoft Defender is not the active engine ({who}): its download settings and ASR rules are not enforced now")
        if prefs and "error" not in prefs:
            _w, n = defender_gates(prefs, require_asr, asr_rules)
            notes.append("When Defender takes over, its current settings would give: " + (f"{len(_w)} gap(s)" if _w else "no gaps") + "; " + (n[0] if n else ""))
            notes.extend(f"  would warn: {x[4:]}" for x in _w)
    remediation = ""
    if warns:
        remediation = ("Open Windows Security > App & browser control (SmartScreen) and Virus & threat protection > Manage settings (cloud protection, "
                       "automatic sample submission). Defender settings by command, in an administrator PowerShell, only if you want them: "
                       "Set-MpPreference -MAPSReporting Advanced; Set-MpPreference -SubmitSamplesConsent SendSafeSamples; "
                       "Set-MpPreference -DisableBlockAtFirstSeen $false; Set-MpPreference -DisableIOAVProtection $false. "
                       "Remove the SaveZoneInformation value from HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments if you did not set it.")
        return "WARN", f"{len(warns)} download protection gate(s) open", warns + notes, remediation
    scope = "Windows gates on; Defender's gates on" if active else "Windows gates on; Defender's gates not enforced now (another antivirus is active)"
    return "PASS", f"Download and attachment protections: {scope}", notes, ""


# ---- collecting -------------------------------------------------------------------------------------------------------------

def parse(text: str):
    start = (text or "").find("{")
    if start < 0:
        return None
    try:
        data = json.loads(text[start:])
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def collect(timeout: float, run=run_hidden):
    try:
        env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
        done = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", SCRIPT], capture_output=True, text=True, errors="replace", timeout=timeout, env=env)
    except Exception:
        return None
    return parse(getattr(done, "stdout", "") or "")


def snapshot(cfg: dict, collector=None, clock=time.monotonic):
    collector = collector or collect
    now = clock()
    age = float(cfg["max_cache_age_seconds"])
    if age > 0 and _cache["snapshot"] is not None and _cache["at"] is not None and 0 <= now - _cache["at"] < age:
        return _cache["snapshot"]
    snap = collector(float(cfg["query_timeout_seconds"]))
    if snap is not None:
        _cache["at"], _cache["snapshot"] = now, snap
    return snap


def defender_mode() -> str:
    """Defender's running mode from the last answer Windows gave ("Normal", "Passive Mode" ...), or "" when there is none. Starts nothing."""
    defender = (_cache["snapshot"] or {}).get("defender") or {}
    return "" if "error" in defender else str(defender.get("mode") or "")


def run(config: dict) -> CheckResult:
    own = config.get("checks", {}).get(CHECK_ID, {})
    cfg = {**DEFAULTS, **own}
    severity = own.get("severity", "MEDIUM")
    if not IS_WINDOWS:
        return CheckResult(CHECK_ID, "SKIP", severity, "Not Windows: the Windows download protections do not apply")
    snap = snapshot(cfg)
    if snap is None:
        return CheckResult(CHECK_ID, "ERROR", severity, "Windows could not be asked about its download protections (PowerShell gave no usable answer)",
                           ["The query timed out, PowerShell is blocked, or it printed something that is not JSON"])
    status, message, details, remediation = evaluate(snap, bool(cfg["require_asr"]), cfg["asr_rules"])
    return CheckResult(CHECK_ID, status, severity, message, details, remediation=remediation)
