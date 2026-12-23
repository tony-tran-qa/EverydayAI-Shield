"""
Check: agent_gate_hooks
Is the agent gate (gate/) still connected to Claude Code? The gate only sees what an AI agent does while its hooks stand in Claude Code's
settings. This check reads the settings and says so when a hook that was connected before is gone or can no longer work.

WARN - a hook that was connected is gone; it runs a file that does not exist, or a copy of the gate in another folder; it looks at some tools
       only; a setting switches every hook off (disableAllHooks, also in a project's own settings) or lets only managed hooks run
       (allowManagedHooksOnly); or the settings file cannot be read. It stays WARN until the hook is back or you press Acknowledge.
PASS - every hook that was connected is there. Problems you acknowledged are listed as notes.
SKIP - the gate was never connected on this PC (it is optional, see gate/README.md).

It also checks the gate's own logs of the last days: a line that was edited, removed or added by hand is a WARN with the file and the line number.

Read-only: it never changes Claude Code's settings. What it remembers (which hooks were connected, what you acknowledged) is in
history\\agent_gate_hooks.json (local, never committed).

Settings (config.json -> checks -> agent_gate_hooks): enabled, severity (HIGH), settings_file, projects_file, managed_folder, gate_folder, log_folder, log_days (14), state_file.
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta
from pathlib import Path

import claude_settings
from engine import CheckResult
from gate import chained

CHECK_ID = "agent_gate_hooks"
ROOT = Path(__file__).resolve().parent.parent
HOOKS = {"PreToolUse": "hook.py", "PermissionRequest": "answers.py", "PostToolUse": "answers.py", "PostToolUseFailure": "answers.py"}
ALL_TOOLS = ("", "*", ".*")
MAX_PROJECTS = 200
LOGS_AGAIN = 900                         # seconds
DEFAULTS = {
    "settings_file": "%USERPROFILE%\\.claude\\settings.json",
    "projects_file": "%USERPROFILE%\\.claude.json",
    "managed_folder": claude_settings.FOLDER,
    "gate_folder": "gate",
    "log_folder": "%USERPROFILE%\\EverydayAI\\gate",
    "log_days": 14,
    "state_file": "history\\agent_gate_hooks.json",
}
REMEDIATION = ("If you took the hook out yourself, press Acknowledge. If not, find out what changed %USERPROFILE%\\.claude\\settings.json "
               "(your backup copies stand beside it), then put the hooks back as shown in gate/README.md and start a new Claude Code session.")


def _path(text) -> Path:
    p = Path(os.path.expandvars(str(text)).replace("\\", os.sep))
    return p if p.is_absolute() else ROOT / p


def _same(a, b) -> bool:
    return os.path.normcase(os.path.normpath(str(a))) == os.path.normcase(os.path.normpath(str(b)))


def _load(path):
    """The settings in a file: {} when there is no file, None when it cannot be read."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _entries(settings, event):
    """(matcher, command, arguments) of every command hook of one event. Anything with another shape is passed over."""
    hooks = settings.get("hooks")
    groups = hooks.get(event) if isinstance(hooks, dict) else None
    for group in groups if isinstance(groups, list) else []:
        listed = group.get("hooks") if isinstance(group, dict) else None
        for h in listed if isinstance(listed, list) else []:
            if isinstance(h, dict) and isinstance(h.get("command"), str):
                args = h.get("args")
                yield str(group.get("matcher") or ""), h["command"], [str(a) for a in args] if isinstance(args, list) else []


def look(settings: dict, event: str, gate: Path, exists=os.path.isfile) -> str:
    """'' when the hook of this event is in place, otherwise what is wrong with the best one found."""
    wanted, found = gate / HOOKS[event], []
    tail = f"gate/{HOOKS[event]}"
    for matcher, command, args in _entries(settings, event):
        parts = args or command.replace('"', " ").replace("'", " ").split()
        if not args and str(wanted).lower() in command.lower():
            parts = [str(wanted)]                                # one command line; the path may have blanks in it
        ours = next((p for p in parts if p.replace("\\", "/").lower().endswith(tail)), None)
        if ours is None:
            continue
        if not _same(ours, wanted):
            found.append(f"runs a copy of the gate in another folder: {ours}")
        elif not exists(ours):
            found.append("runs a file that does not exist")
        elif args and os.path.isabs(command) and not exists(command):
            found.append(f"starts a program that does not exist: {command}")
        elif matcher not in ALL_TOOLS:
            found.append(f"looks at some tools only: {matcher}")
        else:
            return ""
    return found[0] if found else "is not in Claude Code's settings"


def switches(cfg: dict) -> dict:
    """{id: text} of the settings that stop every hook, whoever added them."""
    out = {}
    user = _path(cfg["settings_file"])
    places = [("your settings", user), ("your local settings", user.with_name("settings.local.json"))]
    projects = (_load(_path(cfg["projects_file"])) or {}).get("projects")
    for folder in list(projects if isinstance(projects, dict) else [])[:MAX_PROJECTS]:
        places += [(f"project {Path(folder).name}", Path(folder) / ".claude" / name) for name in ("settings.json", "settings.local.json")]
    for label, path in places:
        data = _load(path) or {}
        if data.get("disableAllHooks") is True:
            out[f"off:{path}"] = f"disableAllHooks is on in {label}: no hook runs there"
    for source, data in claude_settings.managed(cfg["managed_folder"]):
        for key, effect in (("disableAllHooks", "no hook runs"), ("allowManagedHooksOnly", "your own hooks do not run")):
            if (data or {}).get(key) is True:
                out[f"{key}:{source}"] = f"{key} is on in managed settings ({source}): {effect}"
    return out


def problems(cfg: dict, connected) -> tuple:
    """-> ({id: text}, the events whose hook is in place now)."""
    settings = _load(_path(cfg["settings_file"]))
    if settings is None:
        return {"unreadable": "Claude Code's settings file cannot be read, so the hooks cannot be checked"}, []
    state = {event: look(settings, event, _path(cfg["gate_folder"])) for event in HOOKS}
    good = [event for event, wrong in state.items() if not wrong]
    out = {f"{event}:{wrong}": f"The {event} hook {wrong}" for event, wrong in state.items() if wrong and event in connected}
    return {**out, **switches(cfg), **log_problems(cfg)}, good


def log_problems(cfg: dict) -> dict:
    """What is wrong in the gate's day files of the last days. Read again when a file changed, and at the latest after a quarter of an hour:
    a file's time can be set back by hand."""
    folder = _path(cfg["log_folder"])
    first = f"{datetime.now() - timedelta(days=int(cfg['log_days'])):%Y-%m-%d}"
    names = {p.name: p for p in folder.glob(chained.PATTERN)}
    heads = folder / chained.logchain.HEADS_NAME
    key = (first, *((p.name, (s := p.stat()).st_size, s.st_mtime_ns) for p in [*names.values(), heads] if p.is_file()))
    if _logs["key"] != (str(folder), key) or not 0 <= time.monotonic() - _logs["at"] < LOGS_AGAIN:
        wanted = {n for n in [*names, *chained.logchain.load_heads(folder)["files"]] if n[-16:-6] >= first}
        _logs.update(key=(str(folder), key), at=time.monotonic(), found={f"log:{i}": f"The gate's log was changed: {text}" for i, text in chained.problems(folder, wanted).items()})
    return _logs["found"]


_logs: dict = {"key": None, "at": 0.0, "found": {}}


# ---- what is remembered

def load_state(path: Path) -> dict:
    data = _load(path)
    if data is None:
        os.replace(path, path.with_name(f"{path.name}.bad-{datetime.now():%Y%m%d-%H%M%S}"))
        data = {}
    return {key: [str(x) for x in data.get(key) or []] if isinstance(data.get(key), list) else [] for key in ("connected", "acknowledged")}


def save_state(path: Path, state: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _cfg(config: dict) -> dict:
    return {**DEFAULTS, **config.get("checks", {}).get(CHECK_ID, {})}


def refresh(cfg: dict) -> tuple:
    """-> (state, problems, events in place now). A hook seen in place is remembered; an acknowledgement ends when its problem does."""
    path = _path(cfg["state_file"])
    before = load_state(path)
    found, good = problems(cfg, before["connected"])
    state = {"connected": [e for e in HOOKS if e in before["connected"] or e in good], "acknowledged": [i for i in before["acknowledged"] if i in found]}
    if state != before:
        save_state(path, state)
    return state, found, good


def acknowledge(config: dict) -> list:
    """Called by the Acknowledge button. Returns what was cleared (for the log and the screen)."""
    cfg = _cfg(config)
    state, found, _good = refresh(cfg)
    if not state["connected"]:
        return []
    cleared = [text for i, text in found.items() if i not in state["acknowledged"]]
    if cleared:
        save_state(_path(cfg["state_file"]), {**state, "acknowledged": list(found)})
    return cleared


def run(config: dict) -> CheckResult:
    cfg = _cfg(config)
    severity = config.get("checks", {}).get(CHECK_ID, {}).get("severity", "HIGH")
    try:
        state, found, good = refresh(cfg)
    except OSError as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"What was connected before could not be read or saved ({type(exc).__name__})")
    if not state["connected"]:
        return CheckResult(CHECK_ID, "SKIP", severity, "The agent gate is not connected to Claude Code (optional, see gate/README.md)")
    new = [text for i, text in found.items() if i not in state["acknowledged"]]
    notes = [f"acknowledged: {text}" for i, text in found.items() if i in state["acknowledged"]]
    notes += [f"in place: {event}" for event in good]
    if new:
        return CheckResult(CHECK_ID, "WARN", severity, f"The agent gate may not see everything: {len(new)} problem(s) with its hooks", [f"[~] {t}" for t in new] + notes,
                           remediation=REMEDIATION)
    return CheckResult(CHECK_ID, "PASS", severity, f"The agent gate is connected to Claude Code ({len(good)} of {len(HOOKS)} hooks)", notes)
