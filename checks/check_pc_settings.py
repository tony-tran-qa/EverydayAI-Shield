"""
Check: pc_settings
Are the Windows settings right that decide how much a stolen sign-in, a lost laptop or a harmful program can cost? The list is data: pc_settings.toml.

WARN - a setting is not as it should be. Press Acknowledge if you want it that way: it is quiet until the value changes.
FAIL - the same, for a setting that attackers switch on.
PASS - none is wrong. What Windows does not show is listed as "not known".
ERROR - the list cannot be used, or no setting could be read. SKIP - not Windows.

Reads the Windows registry only: no administrator rights, no program started, nothing changed. What you acknowledged is in history\\pc_settings.json.

Settings (config.json -> checks -> pc_settings): enabled, severity (MEDIUM).
"""
from __future__ import annotations

import json
import os
import tomllib
from pathlib import Path

from bulletins import inventory, rules
from engine import CheckResult
from process_utils import could_not_look

CHECK_ID = "pc_settings"
ROOT = Path(__file__).resolve().parent.parent
LIST, STATE = ROOT / "pc_settings.toml", ROOT / "history" / "pc_settings.json"


def on_windows() -> bool:
    return os.name == "nt"


def settings(path=None) -> list:
    """The rules of the list. RuleError when it is damaged: a shorter list would look like a better PC."""
    try:
        blocks = tomllib.loads((path or LIST).read_text(encoding="utf-8"))["setting"]
        return [rules.make(kind="setting", **{k: tuple(v) if isinstance(v, list) else v for k, v in b.items()}) for b in blocks]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise rules.RuleError(f"pc_settings.toml cannot be read ({type(exc).__name__})") from None


def _known() -> dict:
    try:
        data = json.loads(STATE.read_text(encoding="utf-8"))
        return {str(k): str(v) for k, v in data.items()}
    except (OSError, ValueError, AttributeError):
        return {}                                         # then everything is told again


def look(here) -> tuple:
    """-> ([(rule, what was found)], [rules Windows says nothing about], [rules that could not be read], [rules that are right])"""
    wrong, unknown, closed, right = [], [], [], []
    for rule in settings():
        try:
            found = rules.applies(rule, here)
            silent = not found and rule.missing == "unknown" and here.setting(rule.name) is None
        except (OSError, ImportError, ValueError):
            closed.append(rule)
            continue
        (wrong.append((rule, found)) if found else unknown.append(rule) if silent else right.append(rule))
    return wrong, unknown, closed, right


def run(config: dict) -> CheckResult:
    severity = (config.get("checks", {}).get(CHECK_ID) or {}).get("severity", "MEDIUM")
    if not on_windows():
        return CheckResult(CHECK_ID, "SKIP", severity, "Only on Windows")
    try:
        wrong, unknown, closed, right = look(inventory.Inventory())
    except rules.RuleError as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"The list of settings cannot be used: {exc}")
    known = _known()
    new = [(r, f) for r, f in wrong if known.get(r.id) != f]
    lines = [f"[{'!' if r.urgent else '~'}] {r.title} ({f}). {r.close}" for r, f in new]
    notes = [f"acknowledged: {r.title} ({f})" for r, f in wrong if (r, f) not in new]
    notes += [f"not known: {r.id.replace('-', ' ')}. Windows has no value for it; look yourself: {r.close}" for r in unknown] + [f"right: {r.id.replace('-', ' ')}" for r in right]
    for r in closed:
        could_not_look(f"{r.id}: not readable")
    if not right and not wrong and closed:
        return CheckResult(CHECK_ID, "ERROR", severity, "None of the settings could be read", notes)
    if new:
        return CheckResult(CHECK_ID, "FAIL" if any(r.urgent for r, _f in new) else "WARN", severity, f"{len(new)} Windows setting(s) are not as they should be", lines + notes,
                           remediation="\n".join(dict.fromkeys(f"{r.close} {' '.join(r.links[:1])}".strip() for r, _f in new)))
    return CheckResult(CHECK_ID, "PASS", severity, f"{len(right)} Windows settings are right" + (f", {len(wrong)} acknowledged" if wrong else "") + (f", {len(unknown)} not known" if unknown else ""), notes)


def acknowledge(config: dict) -> list:
    """The Acknowledge button: what is wrong now is quiet until its value changes. One that attackers switch on stays."""
    known, wrong = _known(), look(inventory.Inventory())[0]
    kept = {r.id: f for r, f in wrong if not r.urgent}
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_name(STATE.name + ".tmp")
    tmp.write_text(json.dumps(kept, indent=1), encoding="utf-8")
    os.replace(tmp, STATE)
    return [r.title for r, f in wrong if r.id in kept and known.get(r.id) != f]
