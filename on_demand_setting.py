"""The switch "Defender scan of downloads (eShield On-Demand)", shown in the tray menu and under download_guard in the Configure tab: reads and
changes the on-demand scan setting inside the config dict, and says in words what it is doing now.

On means the download guard is enabled and its `on_demand_scan` is "auto" or "always". Switching on enables the guard if it is off (the scan
is part of it) and turns `on_demand_scan` from "off" to "auto"; a value of "always" (testing) is kept. Switching off only sets
`on_demand_scan` to "off": the rest of the download guard keeps running as it was. Pure functions over the dict; saving the file and logging
are the caller's job, and `set_on` returns the changes as {setting: (old, new)} for the log.
"""
from __future__ import annotations

CHECK_ID = "download_guard"
ON_VALUES = ("auto", "always")
NAME = "Defender scan of downloads"
FULL_NAME = f"{NAME} (eShield On-Demand)"
ACTIVE_MODE = "Normal"                       # what Windows reports when Defender is the active antivirus (as in download_guard/engines.py)
STATUS = {"guard off": "Off: it is part of the download guard, which is off",
          "off": "Off",
          "always": "On, also while another antivirus is active (testing)",
          "paused": "Paused: Defender is not the active antivirus. It starts by itself when Defender takes over",
          "active": "On: Defender scans each new file from the web once",
          "waiting": "On, but only while Defender is the active antivirus"}


def is_on(config: dict) -> bool:
    own = (config.get("checks") or {}).get(CHECK_ID)
    if not isinstance(own, dict):
        return False
    return bool(own.get("enabled", False)) and own.get("on_demand_scan", "auto") in ON_VALUES


def set_on(config: dict, on: bool) -> dict:
    changes = {}
    own = (config.get("checks") or {}).get(CHECK_ID)
    if not isinstance(own, dict):
        if not on:
            return changes
        own = config.setdefault("checks", {})[CHECK_ID] = {"severity": "HIGH"}
        changes[f"{CHECK_ID} (added)"] = (None, True)

    def put(key, value):
        old = own.get(key)
        if old != value:
            own[key] = value
            changes[f"{CHECK_ID}.{key}"] = (old, value)

    if on:
        put("enabled", True)
        if own.get("on_demand_scan", "auto") not in ON_VALUES:
            put("on_demand_scan", "auto")
    else:
        put("on_demand_scan", "off")
    return changes


def wanted(config: dict) -> bool:
    """The scan's own switch, whether or not the guard is enabled."""
    own = (config.get("checks") or {}).get(CHECK_ID)
    return isinstance(own, dict) and own.get("on_demand_scan", "auto") in ON_VALUES


def state(config: dict, defender_mode: str = "") -> str:
    """A key of STATUS. `defender_mode` is what Windows last reported, or "" when that is not known."""
    if not wanted(config):
        return "off"
    if not is_on(config):
        return "guard off"
    if config["checks"][CHECK_ID].get("on_demand_scan", "auto") == "always":
        return "always"
    if not defender_mode:
        return "waiting"
    return "active" if defender_mode == ACTIVE_MODE else "paused"


def menu_text(config: dict, defender_mode: str = "") -> str:
    return FULL_NAME + (": paused" if state(config, defender_mode) == "paused" else "")
