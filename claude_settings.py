"""Where Claude Code finds managed settings on Windows, for the checks that read them. Read-only, never raises.

From Claude Code's documentation ("Deploy managed settings", read 2026-12-23): a file managed-settings.json and drop-in files managed-settings.d/*.json in
C:\\Program Files\\ClaudeCode, and a registry value named Settings (JSON text) under SOFTWARE\\Policies\\ClaudeCode in HKLM and in HKCU. The older folder
C:\\ProgramData\\ClaudeCode is not read by Claude Code any more. Every source found is returned; which one wins is Claude Code's own rule.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

FOLDER = "%ProgramFiles%\\ClaudeCode"
REG_KEY, REG_VALUE = r"SOFTWARE\Policies\ClaudeCode", "Settings"


def registry_values() -> list:
    """[(label, JSON text)] of the policy values that exist."""
    try:
        import winreg
    except ImportError:
        return []
    out = []
    for label, hive in (("HKLM policy", winreg.HKEY_LOCAL_MACHINE), ("HKCU policy", winreg.HKEY_CURRENT_USER)):
        try:
            with winreg.OpenKey(hive, REG_KEY) as key:
                out.append((label, str(winreg.QueryValueEx(key, REG_VALUE)[0])))
        except OSError:
            continue
    return out


def managed(folder=FOLDER, registry=registry_values) -> list:
    """[(label, settings)]; settings is None when that source is there but cannot be read as JSON settings."""
    base = Path(os.path.expandvars(str(folder)).replace("\\", os.sep))
    found = []
    for path in [base / "managed-settings.json", *sorted((base / "managed-settings.d").glob("*.json"))]:
        try:
            found.append((path.name, path.read_text(encoding="utf-8-sig")))
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            found.append((path.name, ""))
    return [(label, _parsed(text)) for label, text in found + list(registry())]


def _parsed(text):
    try:
        data = json.loads(text)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None
