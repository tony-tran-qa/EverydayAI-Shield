"""
Check: claude_desktop_update
Tells you when Claude Desktop updated, or tried to update and did not finish, and keeps the warning until you acknowledge it.

WARN - an update was seen that you have not acknowledged. Two kinds, same status, different text:
         * updated: the installed version changed (A -> B). The update succeeded.
         * failed:  the update did not finish. Either signal, after `fail_after_minutes` (both are named in the text):
                    1. the app quit to install an update (a line in its log) and the installed version is unchanged, or
                    2. Windows' app-deployment log shows an install or update of a version HIGHER than the installed one
                       (events 855, 658, 638, 603, 401, 404, 678) and the installed version is still lower.
                    It may still finish later, and then a second "updated" warning is added.
PASS - nothing waiting for you (green). Pressing Acknowledge on the card clears every waiting item and records when.

How it knows, at low cost: the installed version is read from the per-user package registry (read-only, no process is
started); the app's own log file is read only from where it was last read (a few KB at most); the deployment log is queried
read-only, once per scan, only for events newer than the last scan. Nothing is written except this
check's own state file (history\\claude_update_state.json), which also keeps the versions seen and what was acknowledged, so
the history is traceable. The first run only records the current version (no warning).

Windows logs "failed" errors (0x80073D06) while a successful update retries the OLD version. The rule above (the version in
the event must be higher than the installed one) is what keeps those retries from being counted as failures.
"""

from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

from engine import CheckResult
from process_utils import run_hidden

CHECK_ID = "claude_desktop_update"
ROOT = Path(__file__).resolve().parent.parent
STAMP = "%Y-%m-%d %H:%M:%S"
REG_KEY = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"
DEFAULTS = {
    "package_name": "Claude",
    "log_path": "%LOCALAPPDATA%\\Claude\\Logs\\main.log",
    "attempt_pattern": "going down for update",
    "fail_after_minutes": 30,
    "state_file": "history\\claude_update_state.json",
}
APPX_LOG = "Microsoft-Windows-AppXDeploymentServer/Operational"
APPX_IDS = (855, 658, 638, 603, 401, 404, 678)
READ_LIMIT = 64 * 1024
QUERY_TIMEOUT = 30
KEEP_APPX_DAYS = 7
KEEP_VERSIONS = 20
KEEP_ACKS = 50
KEEP_TRIES = 2                 # install attempts are remembered for this many target versions only (the newest)
ATTEMPT_GAP_MINUTES = 10       # one install attempt writes several events within seconds; a longer pause starts a new attempt


# --- Pure helpers (unit-tested) ------------------------------------------------

def parse_version(text: str) -> tuple:
    return tuple(int(p) for p in re.findall(r"\d+", text))


def newest_version(package_keys, name: str) -> str:
    """Highest version among registry keys like 'Claude_19.39161.1.0_x64__pzs8sxrjxfjjc'; '' if none."""
    found = []
    for key in package_keys:
        m = re.match(rf"^{re.escape(name)}_(\d+(?:\.\d+)+)_", key)
        if m:
            found.append(m.group(1))
    return max(found, key=parse_version) if found else ""


def new_state() -> dict:
    return {"seen_version": "", "versions": [], "log_offset": None, "attempt": None, "pending": [], "acknowledged": [],
            "appx_since": "", "appx": {}, "appx_flagged": [], "tries": {}, "tries_since": ""}


def _count_attempt(state: dict, target: str, when: datetime):
    """Count install attempts of `target` from the deployment log: events less than ATTEMPT_GAP_MINUTES apart are one attempt.
    Only the newest KEEP_TRIES target versions are kept, so the state file stays tiny."""
    tries = state.setdefault("tries", {})
    stamp = when.strftime(STAMP)
    entry = tries.get(target)
    if not entry:
        tries[target] = {"count": 1, "first": stamp, "last": stamp}
    elif when - datetime.strptime(entry["last"], STAMP) >= timedelta(minutes=ATTEMPT_GAP_MINUTES):
        entry["count"] += 1
        entry["last"] = stamp
    elif stamp > entry["last"]:
        entry["last"] = stamp
    while len(tries) > KEEP_TRIES:
        del tries[next(iter(tries))]


def _event(kind: str, now: datetime, **fields) -> dict:
    return {"kind": kind, "detected": now.strftime(STAMP), **fields}


def _add_failure(state: dict, now: datetime, reason: str):
    """One failure warning per installed version while it waits for you; a second signal is added as another reason."""
    for e in state["pending"]:
        if e["kind"] == "failed" and e["version"] == state["seen_version"]:
            if reason not in e["reasons"]:
                e["reasons"].append(reason)
            return
    state["pending"].append(_event("failed", now, version=state["seen_version"], reasons=[reason]))


def evaluate(state: dict, version: str, attempt_lines: int, now: datetime, fail_after_minutes: int = 30, targets=None) -> list:
    """Update `state` in place. `targets` = [(time, event id, version)] from the deployment log (newer than the last query).
    Returns the plain-English lines for what changed (for the log)."""
    changes = []
    stamp = now.strftime(STAMP)
    state["appx_since"] = stamp
    if not state["seen_version"]:
        state["seen_version"] = version
        state["versions"].append({"version": version, "first_seen": stamp})
        changes.append(f"first run: recorded installed version {version} (no warning)")
        state["attempt"] = None
        return changes

    if attempt_lines and not state["attempt"]:
        state["attempt"] = {"started": stamp, "version": state["seen_version"]}
        changes.append(f"update attempt seen (app quit to update) while version is {state['seen_version']}")

    if version and version != state["seen_version"]:
        old = state["seen_version"]
        state["pending"].append(_event("updated", now, old=old, new=version))
        state["versions"] = (state["versions"] + [{"version": version, "first_seen": stamp}])[-KEEP_VERSIONS:]
        state["seen_version"] = version
        state["attempt"] = None
        changes.append(f"version changed {old} -> {version}: warning added (updated)")

    # signal 2: the deployment log tried to install a version higher than the installed one
    installed = parse_version(state["seen_version"])
    for when, _event_id, target in sorted(targets or [], key=lambda t: t[0]):
        if parse_version(target) > installed:                   # counted even after the target was flagged: retries show up here
            if not state.get("tries_since"):
                state["tries_since"] = stamp
            _count_attempt(state, target, when)
    for when, event_id, target in (targets or []):
        if parse_version(target) > installed and target not in state["appx_flagged"]:
            entry = state["appx"].setdefault(target, {"first": when.strftime(STAMP), "ids": []})
            if event_id not in entry["ids"]:
                entry["ids"].append(event_id)
                changes.append(f"deployment log: event {event_id} at {when:%H:%M:%S} for version {target}, installed is {state['seen_version']}")
    for target in list(state["appx"]):
        entry = state["appx"][target]
        first = datetime.strptime(entry["first"], STAMP)
        if parse_version(target) <= installed:
            del state["appx"][target]                       # it landed: the "updated" warning covers it
        elif now - first >= timedelta(minutes=fail_after_minutes):
            _add_failure(state, now, f"Windows tried to install {target} at {entry['first'][:16]} (deployment events "
                                     f"{', '.join(map(str, entry['ids']))}) but the installed version is still {state['seen_version']}")
            state["appx_flagged"] = (state["appx_flagged"] + [target])[-20:]
            del state["appx"][target]
            changes.append(f"install of {target} (first seen {entry['first']}) not complete after {fail_after_minutes} min: warning added (failed)")
        elif now - first > timedelta(days=KEEP_APPX_DAYS):
            del state["appx"][target]

    attempt = state["attempt"]
    if attempt and version == attempt["version"]:
        started = datetime.strptime(attempt["started"], STAMP)
        if now - started >= timedelta(minutes=fail_after_minutes):
            _add_failure(state, now, f"the app quit to update at {attempt['started'][:16]} but the installed version is unchanged")
            state["attempt"] = None
            changes.append(f"update attempt of {attempt['started']} did not finish in {fail_after_minutes} min: warning added (failed)")
    return changes


def describe(event: dict) -> str:
    if event["kind"] == "updated":
        return (f"Claude Desktop UPDATED: {event['old']} -> {event['new']} (seen {event['detected'][:16]}). "
                f"The update succeeded.")
    return (f"Claude Desktop update DID NOT FINISH (installed version is {event['version']}, seen {event['detected'][:16]}): "
            + "; ".join(event["reasons"]) + ".")


def acknowledge_state(state: dict, now: datetime) -> list:
    """Clear every waiting item, recording each in `acknowledged`. Returns the descriptions that were cleared."""
    cleared = [describe(e) for e in state["pending"]]
    stamp = now.strftime(STAMP)
    for e in state["pending"]:
        state["acknowledged"].append({**e, "acknowledged": stamp})
    state["acknowledged"] = state["acknowledged"][-KEEP_ACKS:]
    state["pending"] = []
    return cleared


# --- State file ---------------------------------------------------------------------

def _cfg(config: dict) -> dict:
    return {**DEFAULTS, **config.get("checks", {}).get(CHECK_ID, {})}


def state_path(config: dict) -> Path:
    p = Path(os.path.expandvars(_cfg(config)["state_file"]))
    return p if p.is_absolute() else ROOT / p


def load_state(path: Path) -> dict:
    if not path.is_file():
        return new_state()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or "seen_version" not in data:
            raise ValueError("not a state file")
        return {**new_state(), **data}
    except (ValueError, OSError):
        os.replace(path, path.with_name(f"{path.name}.bad-{datetime.now():%Y%m%d-%H%M%S}"))
        return new_state()


def save_state(path: Path, state: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(tmp, path)


# --- Reading the machine (small, read-only) ---------------------------------------------

def installed_version(name: str) -> str:
    if sys.platform != "win32":
        return ""
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_KEY) as handle:
        keys = [winreg.EnumKey(handle, i) for i in range(winreg.QueryInfoKey(handle)[0])]
    return newest_version(keys, name)


def read_attempt_lines(log_path: Path, pattern: str, state: dict) -> int:
    """Count new log lines holding `pattern`, reading only bytes added since last time. First call just notes the end."""
    try:
        size = log_path.stat().st_size
    except OSError:
        return 0
    offset = state.get("log_offset")
    state["log_offset"] = size
    if offset is None:
        return 0
    if size < offset:      # the log was replaced or rotated: read it from the start
        offset = 0
    if size == offset:
        return 0
    with open(log_path, "rb") as fh:
        fh.seek(max(offset, size - READ_LIMIT))
        text = fh.read(READ_LIMIT).decode("utf-8", errors="replace")
    return sum(1 for line in text.splitlines() if pattern.lower() in line.lower())


def parse_events(text: str, name: str) -> list:
    """Lines 'YYYY-MM-DD HH:MM:SS|id|message' -> [(time, id, highest version of the package named in the message)]."""
    found = []
    for line in text.splitlines():
        parts = line.split("|", 2)
        if len(parts) != 3:
            continue
        try:
            when = datetime.strptime(parts[0].strip(), STAMP)
            event_id = int(parts[1])
        except ValueError:
            continue
        versions = re.findall(rf"{re.escape(name)}_(\d+(?:\.\d+)+)_", parts[2])
        if versions:
            found.append((when, event_id, max(versions, key=parse_version)))
    return found


def deployment_targets(name: str, since: str, now: datetime):
    """Read-only query of the app-deployment log for events newer than `since` (None if the query could not be made)."""
    start = since or (now - timedelta(minutes=10)).strftime(STAMP)
    script = ("$ErrorActionPreference='SilentlyContinue'; "
              f"Get-WinEvent -FilterHashtable @{{LogName='{APPX_LOG}'; Id={','.join(map(str, APPX_IDS))}; "
              f"StartTime=[datetime]'{start}'}} | ForEach-Object {{ '{{0}}|{{1}}|{{2}}' -f $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'), $_.Id, "
              "($_.Message -replace '\\s+',' ') }")
    try:
        done = run_hidden(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, text=True, errors="replace", timeout=QUERY_TIMEOUT)
    except Exception:
        return None
    return parse_events(done.stdout or "", name)


# --- The check ---------------------------------------------------------------------------

def _fingerprint(state: dict) -> str:
    """State without the query time, so a quiet scan writes nothing."""
    return json.dumps({k: v for k, v in state.items() if k != "appx_since"}, sort_keys=True)


def result_from_state(state: dict, version: str, severity: str) -> CheckResult:
    pending = state["pending"]
    versions = [f"{v['version']} (first seen {v['first_seen'][:16]})" for v in state["versions"][-5:]]
    acked = [f"acknowledged {a['acknowledged'][:16]}: {a['kind']} {a.get('new') or a.get('version')}" for a in state["acknowledged"][-3:]]
    tries = [f"Install attempts: {t} x{e['count']} (first {e['first'][:16]}, last {e['last'][:16]}, "
             f"{'not installed yet' if parse_version(t) > parse_version(version) else 'installed'})"
             for t, e in list(state.get("tries", {}).items())[::-1]]
    if tries:
        tries.append(f"Attempts are counted since {state.get('tries_since', '')[:16]}; one attempt = events less than "
                     f"{ATTEMPT_GAP_MINUTES} min apart; the last {KEEP_TRIES} target versions are kept")
    details = [f"Installed version: {version or 'unknown'}"] + [f"Versions seen: {v}" for v in versions] + tries + acked
    if not pending:
        return CheckResult(CHECK_ID, "PASS", severity, f"Claude Desktop {version}: no update waiting for you", details=details)
    message = " | ".join(describe(e) for e in pending)
    return CheckResult(CHECK_ID, "WARN", severity, message,
                       details=[describe(e) for e in pending] + details,
                       remediation="Press Acknowledge on this card once you have read it. The card turns green and the date is recorded. "
                                   "Nothing was changed on your PC by this check.")


def run(config: dict, _now=None, _version=None, _lines=None, _targets=None) -> CheckResult:
    cfg = _cfg(config)
    severity = config.get("checks", {}).get(CHECK_ID, {}).get("severity", "MEDIUM")
    now = _now or datetime.now()
    path = state_path(config)
    state = load_state(path)
    before = _fingerprint(state)
    try:
        version = _version if _version is not None else installed_version(cfg["package_name"])
    except OSError as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"Could not read the installed version: {exc}")
    if not version:
        return CheckResult(CHECK_ID, "PASS", severity, f"{cfg['package_name']} package not installed; nothing to track")
    lines = _lines if _lines is not None else read_attempt_lines(Path(os.path.expandvars(cfg["log_path"])), cfg["attempt_pattern"], state)
    if _targets is not None:
        targets = _targets
    elif not state["seen_version"]:
        targets = []                      # first run: nothing from before it is judged
    else:
        targets = deployment_targets(cfg["package_name"], state.get("appx_since", ""), now)
    since_before = state.get("appx_since", "")
    changes = evaluate(state, version, lines, now, int(cfg["fail_after_minutes"]), targets or [])
    if targets is None:
        state["appx_since"] = since_before    # query failed: ask again from the same point next scan
    if _fingerprint(state) != before:
        save_state(path, state)
    log = _logger()
    for c in changes:
        log.info("Claude update tracking: %s", c)
    return result_from_state(state, version, severity)


def acknowledge(config: dict, _now=None) -> list:
    """Called by the Acknowledge button. Returns what was cleared (for the log and the screen)."""
    path = state_path(config)
    state = load_state(path)
    cleared = acknowledge_state(state, _now or datetime.now())
    if cleared:
        save_state(path, state)
    return cleared


def _logger():
    import logging
    return logging.getLogger("EverydayAI-Shield")
