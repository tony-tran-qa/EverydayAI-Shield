"""The tray's "eShield On-Demand" switch: reads and changes the on-demand scan setting inside the config dict.

On means the download guard is enabled and its `on_demand_scan` is "auto" or "always". Switching on enables the guard if it is off (the scan
is part of it) and turns `on_demand_scan` from "off" to "auto"; a value of "always" (testing) is kept. Switching off only sets
`on_demand_scan` to "off": the rest of the download guard keeps running as it was. Pure functions over the dict; saving the file and logging
are the caller's job, and `set_on` returns the changes as {setting: (old, new)} for the log.
"""
from __future__ import annotations

CHECK_ID = "download_guard"
ON_VALUES = ("auto", "always")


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
