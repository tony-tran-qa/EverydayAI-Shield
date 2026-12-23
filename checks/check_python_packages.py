"""
Check: python_packages
Watches the Python libraries Shield depends on (the names in requirements.txt, plus your own list) in the Python that runs Shield, so a library that
changes by itself, drops below what Shield asks for, or has a published vulnerability does not go unnoticed. Alert only: it never installs,
upgrades or removes anything. Off by default (config.local.json -> checks -> python_packages -> enabled).

WARN - a watched library changed since you last looked (upgraded, downgraded, changed, installed or removed), or one is older than the minimum in
       requirements.txt, or the advisory audit could not run. A change stays on the card until you press Acknowledge (or Ack-All); the other two
       stay until the cause is fixed. A downgrade or a removal is worth a closer look: updates normally go up.
FAIL - the optional advisory audit found a published vulnerability in a watched library (and it is not on pip-audit-ignore.txt). Never cleared by a button:
       upgrade the library yourself (the card shows the command) or add a dated, explained entry to pip-audit-ignore.txt.
PASS - nothing above.

How: versions come from the installed package metadata (importlib.metadata, read-only, no process started). The first run only records the versions.
The advisory audit is a separate switch (`audit`: off or auto, default off). When on, it runs pip-audit (a program you installed; found only at the full path in
`pip_audit_path`, or in the Scripts folder of the Python that runs Shield, never through PATH) at most every `audit_interval_hours`. pip-audit sends the library
names and versions to the Python Package Index (pypi.org) to look them up. A failed audit keeps the last known result and says so.

Settings (config.json -> checks -> python_packages): enabled (false), severity (MEDIUM), requirements_file (requirements.txt), extra_packages ([]),
state_file (history\\python_packages_state.json), audit ("off"), pip_audit_path (""), ignore_file (pip-audit-ignore.txt), audit_interval_hours (24),
audit_timeout_seconds (120).
"""

from __future__ import annotations

import json
import ntpath
import os
import posixpath
import re
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

from engine import CheckResult
from process_utils import run_hidden

CHECK_ID = "python_packages"
ROOT = Path(__file__).resolve().parent.parent
STAMP = "%Y-%m-%d %H:%M:%S"
DEFAULTS = {
    "requirements_file": "requirements.txt",
    "extra_packages": [],
    "state_file": "history\\python_packages_state.json",
    "audit": "off",
    "pip_audit_path": "",
    "ignore_file": "pip-audit-ignore.txt",
    "audit_interval_hours": 24,
    "audit_timeout_seconds": 120,
}
MAX_WATCHED = 100
MAX_PENDING = 50
KEEP_HISTORY = 30
KEEP_ACKS = 50
RETRY_HOURS = 1                # after a failed audit
SHOWN_IDS = 10
SHOWN_FIXES = 5
CHANGE_KINDS = ("upgraded", "downgraded", "changed", "installed", "removed")
CLOSER_LOOK = ("downgraded", "removed")


# --- Pure helpers (unit-tested) ------------------------------------------------

def normalize(name) -> str:
    return re.sub(r"[-_.]+", "-", str(name).strip()).lower()


_REQ = re.compile(r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?P<spec>[^;#]*)")
_MIN = re.compile(r"(?:>=|==|~=)\s*([0-9][A-Za-z0-9.+!_-]*)")


def parse_requirements(text) -> list:
    """[(normalised name, minimum version or '')] from requirements.txt text. Comments, option lines and links are skipped."""
    found: dict = {}
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or "://" in line:                      # links and options do not start like a library name, so the pattern below skips them
            continue
        m = _REQ.match(line)
        if not m:
            continue
        low = _MIN.search(m.group("spec"))
        found.setdefault(normalize(m.group("name")), low.group(1) if low else "")
    return list(found.items())


def version_key(text) -> tuple:
    m = re.match(r"\s*v?(\d+(?:\.\d+)*)", str(text or ""))
    return tuple(int(p) for p in m.group(1).split(".")) if m else ()


def compare(a, b) -> int:
    """1 when a is newer than b, -1 when older, 0 when the numbers are equal (a suffix such as rc1 or post1 is not ranked)."""
    ka, kb = version_key(a), version_key(b)
    size = max(len(ka), len(kb))
    ka, kb = ka + (0,) * (size - len(ka)), kb + (0,) * (size - len(kb))
    return (ka > kb) - (ka < kb)


def watched_names(cfg: dict, requirements: list) -> list:
    extra = cfg.get("extra_packages") or []
    if isinstance(extra, str):
        extra = [extra]
    names = [n for n, _ in requirements] + [normalize(x) for x in extra if isinstance(x, str) and x.strip()]
    return list(dict.fromkeys(names))[:MAX_WATCHED]


def new_state() -> dict:
    return {"versions": None, "pending": [], "acknowledged": [], "history": [], "audit": {}}


def _stamp(now: datetime) -> str:
    return now.strftime(STAMP)


def _kind(old: str, new: str) -> str:
    if not old:
        return "installed"
    if not new:
        return "removed"
    return {1: "upgraded", -1: "downgraded", 0: "changed"}[compare(new, old)]


def evaluate(state: dict, installed: dict, now: datetime) -> list:
    """Compare the installed versions ({name: version, '' = not installed}) with the ones recorded at the last scan.
    The first run only records. A library newly added to the watch list is recorded without an alert. Returns the new events."""
    when = _stamp(now)
    seen = state.get("versions")
    if seen is None:
        state["versions"] = dict(installed)
        state["history"] = [{"at": when, "kind": "baseline", "count": sum(1 for v in installed.values() if v)}]
        return []
    events = []
    for name in sorted(installed):
        new, old = installed[name], seen.get(name)
        if old is None or old == new:
            continue
        events.append({"kind": _kind(old, new), "name": name, "old": old, "new": new, "at": when})
    state["versions"] = dict(installed)
    if events:
        state["pending"] = (state["pending"] + events)[-MAX_PENDING:]
        state["history"] = (state["history"] + events)[-KEEP_HISTORY:]
    return events


def describe(event: dict) -> str:
    kind, name = event["kind"], event["name"]
    if kind == "installed":
        text = f"{name} {event['new']} was installed (it was not installed before)"
    elif kind == "removed":
        text = f"{name} {event['old']} was removed"
    else:
        text = f"{name} {event['old']} -> {event['new']} ({kind})"
    return f"{text} at {event['at'][:16]}" + (" - look closer: updates normally go up" if kind in CLOSER_LOOK else "")


def below_minimum(requirements: list, installed: dict) -> list:
    """Libraries that are installed but older than the minimum requirements.txt asks for."""
    return [{"name": n, "installed": installed.get(n, ""), "minimum": m} for n, m in requirements
            if installed.get(n) and compare(installed[n], m) < 0]


def acknowledge_state(state: dict, now: datetime) -> list:
    cleared = [describe(e) for e in state["pending"]]
    if cleared:
        when = _stamp(now)
        state["acknowledged"] = (state["acknowledged"] + [{"at": when, "text": t} for t in cleared])[-KEEP_ACKS:]
        state["pending"] = []
    return cleared


# --- The optional advisory audit -----------------------------------------------

def _is_absolute(path: str) -> bool:
    return bool(path) and (ntpath.isabs(path) or posixpath.isabs(path))


def locate_pip_audit(configured: str = "", prefix=None, exists=os.path.isfile):
    """Full path of pip-audit, or None. Never searched for on PATH or in the current folder."""
    if configured:
        return configured if _is_absolute(configured) and exists(configured) else None
    candidate = os.path.join(prefix or sys.prefix, "Scripts", "pip-audit.exe")
    return candidate if exists(candidate) else None


def audit_command(exe: str, ignore_args) -> list:
    return [exe, "--local", "--format", "json", "--progress-spinner", "off"] + list(ignore_args)


def parse_audit(text, watched) -> tuple:
    """-> (ok, vulnerabilities, note). Only libraries on the watch list are kept. Accepts both pip-audit JSON shapes (a list, or {"dependencies": [...]})."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return False, [], "pip-audit did not return JSON"
    deps = data.get("dependencies") if isinstance(data, dict) else data
    if not isinstance(deps, list):
        return False, [], "pip-audit returned JSON in an unexpected shape"
    found = []
    for dep in deps:
        if not isinstance(dep, dict) or normalize(dep.get("name", "")) not in watched:
            continue
        vulns = [v for v in (dep.get("vulns") or []) if isinstance(v, dict)]
        if not vulns:
            continue
        ids = [str(v["id"]) for v in vulns if v.get("id")]
        fixes = {str(f) for v in vulns for f in (v.get("fix_versions") or [])}
        found.append({"name": normalize(dep["name"]), "version": str(dep.get("version", "")), "ids": ids[:SHOWN_IDS],
                      "fix": sorted(fixes, key=version_key)[:SHOWN_FIXES]})
    return True, found, ""


def audit_due(state: dict, now: datetime, hours) -> bool:
    audit = state.get("audit") or {}
    try:
        last = datetime.strptime(audit.get("at", ""), STAMP)
    except ValueError:
        return True
    wait = timedelta(hours=max(1, int(hours))) if audit.get("ok") else timedelta(hours=RETRY_HOURS)
    return now < last or now - last >= wait


def run_audit(exe: str, runner, timeout, ignore_args, watched, previous: dict, now: datetime) -> dict:
    """One audit. A failed run keeps the vulnerabilities found last time (a network blip must not make them disappear)."""
    code, out, err = runner(audit_command(exe, ignore_args), timeout)
    if code is None:
        ok, vulns, note = False, [], "pip-audit could not be run or ran out of time"
    elif code not in (0, 1):
        ok, vulns, note = False, [], f"pip-audit stopped with exit code {code}"
    else:
        ok, vulns, note = parse_audit(out, watched)
    if not ok:
        vulns = list((previous or {}).get("vulns") or [])
    return {"at": _stamp(now), "ok": ok, "vulns": vulns, "note": note}


# --- Settings, state file, reading the machine -----------------------------------

def _cfg(config: dict) -> dict:
    return {**DEFAULTS, **config.get("checks", {}).get(CHECK_ID, {})}


def _path(text: str) -> Path:
    p = Path(os.path.expandvars(text))
    return p if p.is_absolute() else ROOT / p


def state_path(config: dict) -> Path:
    return _path(_cfg(config)["state_file"])


def load_state(path: Path) -> dict:
    if not path.is_file():
        return new_state()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or "versions" not in data:
            raise ValueError("not a state file")
        return {**new_state(), **data}
    except (ValueError, OSError):
        stamp, n = f"{datetime.now():%Y%m%d-%H%M%S}", 0
        while path.with_name(f"{path.name}.bad-{stamp}" + (f"-{n}" if n else "")).exists():
            n += 1
        os.replace(path, path.with_name(f"{path.name}.bad-{stamp}" + (f"-{n}" if n else "")))
        return new_state()


def save_state(path: Path, state: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def installed_versions(names) -> dict:
    """{name: version}, '' when a library is not installed (or its metadata is unreadable). Read-only."""
    from importlib import metadata
    found = {}
    for name in names:
        try:
            found[name] = metadata.version(name)
        except Exception:
            found[name] = ""
    return found


def read_requirements(cfg: dict) -> str:
    try:
        return _path(cfg["requirements_file"]).read_text(encoding="utf-8")
    except OSError:
        return ""


def default_runner(argv, timeout):
    try:
        done = run_hidden(argv, capture_output=True, text=True, errors="replace", timeout=timeout)
        return done.returncode, done.stdout or "", done.stderr or ""
    except Exception:
        return None, "", ""


def ignore_arguments(cfg: dict, today: date) -> tuple:
    """('--ignore-vuln', id, ...) for the unexpired entries of pip-audit-ignore.txt (what CI passes), and a note when the file is unreadable."""
    path = _path(cfg["ignore_file"])
    if not path.is_file():
        return [], ""
    try:
        import audit_ignore
        return audit_ignore.pip_audit_args(audit_ignore.load(path), today), ""
    except (OSError, ValueError, ImportError) as exc:
        return [], f"{path.name} could not be read ({type(exc).__name__}); nothing is ignored"


# --- Result ----------------------------------------------------------------------

def _fingerprint(state: dict) -> str:
    return json.dumps(state, sort_keys=True)


def result_from_state(state: dict, installed: dict, low: list, problems: list, severity: str, audit_on: bool) -> CheckResult:
    pending = state["pending"]
    vulns = ((state.get("audit") or {}).get("vulns") or []) if audit_on else []        # an old result is not shown once the audit is switched off
    shown =[f"{n} {v}" if v else f"{n} (not installed)" for n, v in sorted(installed.items())]
    audit = state.get("audit") or {}
    details = [f"Watched in this Python ({sys.version.split()[0]}): " + ", ".join(shown)] if shown else ["Nothing to watch: requirements.txt lists no libraries"]
    if audit_on and audit.get("at"):
        details.append(f"Advisory audit {'finished' if audit.get('ok') else 'FAILED'} {audit['at'][:16]}" + (f": {audit['note']}" if audit.get("note") else ""))
    details += [f"Acknowledged {a['at'][:16]}: {a['text']}" for a in state["acknowledged"][-3:]]
    if vulns:
        lines = [f"{v['name']} {v['version']}: {', '.join(v['ids'])}" + (f" (fixed in {', '.join(v['fix'])})" if v["fix"] else " (no fixed version yet)") for v in vulns]
        names = " ".join(f'"{v["name"]}"' for v in vulns)
        return CheckResult(CHECK_ID, "FAIL", severity, "Known vulnerability in a watched library: " + "; ".join(lines),
                           details=lines + [describe(e) for e in pending] + problems + details,
                           remediation=f"Upgrade it yourself: python -m pip install --upgrade {names}. Then re-run the scan. This check changes nothing. "
                                       "If it cannot be fixed yet, add a dated, explained entry to pip-audit-ignore.txt.")
    notes = [describe(e) for e in pending]
    notes += [f"{b['name']} {b['installed']} is older than the {b['minimum']} that requirements.txt asks for" for b in low]
    notes += problems
    if not notes:
        return CheckResult(CHECK_ID, "PASS", severity, f"Python libraries: {len([v for v in installed.values() if v])} watched, none changed since you last looked",
                           details=details)
    fix = ""
    if low:
        fix = "Upgrade the old one yourself: python -m pip install --upgrade " + " ".join(f'"{b["name"]}>={b["minimum"]}"' for b in low) + ". "
    return CheckResult(CHECK_ID, "WARN", severity, " | ".join(notes), details=notes + details,
                       remediation=(fix + "A change stays here until you press Acknowledge. If you did not update it yourself, find out what ran pip "
                                    "(or which updater) before you acknowledge. This check changes nothing."))


def run(config: dict, _now=None, _installed=None, _requirements=None, _runner=None, _locate=None, _today=None) -> CheckResult:
    cfg = _cfg(config)
    severity = config.get("checks", {}).get(CHECK_ID, {}).get("severity", "MEDIUM")
    now = _now or datetime.now()
    try:
        text = _requirements if _requirements is not None else read_requirements(cfg)
        reqs = parse_requirements(text)
        names = watched_names(cfg, reqs)
        installed = _installed if _installed is not None else installed_versions(names)
        installed = {n: installed.get(n, "") for n in names}
        path = state_path(config)
        state = load_state(path)
        before = _fingerprint(state)
        events = evaluate(state, installed, now)
        problems = []
        audit_on = str(cfg["audit"]).lower() == "auto"
        if audit_on:
            problems += _audit_step(cfg, state, names, now, _runner, _locate, _today)
        if _fingerprint(state) != before:
            save_state(path, state)
        log = _logger()
        for e in events:
            log.info("Python library change: %s", describe(e))
        return result_from_state(state, installed, below_minimum(reqs, installed), problems, severity, audit_on)
    except Exception as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"Could not check the Python libraries: {type(exc).__name__}")


def _audit_step(cfg, state, names, now, runner, locate, today) -> list:
    exe = (locate or locate_pip_audit)(cfg["pip_audit_path"])
    if not exe:
        return ["The advisory audit is on, but pip-audit was not found (install it with: python -m pip install pip-audit, or set pip_audit_path to its full path)"]
    problems = []
    if audit_due(state, now, cfg["audit_interval_hours"]):
        args, note = ignore_arguments(cfg, today or date.today())
        if note:
            problems.append(note)
        before = bool(((state.get("audit") or {}).get("vulns")))
        state["audit"] = run_audit(exe, runner or default_runner, int(cfg["audit_timeout_seconds"]), args, set(names), state.get("audit") or {}, now)
        if bool(state["audit"]["vulns"]) != before or not state["audit"]["ok"]:
            _logger().info("Python library audit: %s", state["audit"]["note"] or f"{len(state['audit']['vulns'])} vulnerable watched libraries")
    if not (state.get("audit") or {}).get("ok", True):
        problems.append(f"The advisory audit could not run: {state['audit']['note']} (last known result kept)")
    return problems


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
