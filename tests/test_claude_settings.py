"""Managed settings of Claude Code: the file, the drop-in files and the registry values."""
import importlib.util
import json
import sys
import types
from pathlib import Path

import claude_settings as cs

ROOT = Path(__file__).resolve().parent.parent


def test_every_source_is_returned_and_a_broken_one_is_none(tmp_path):
    (tmp_path / "managed-settings.json").write_text('\ufeff{"a": 1}', encoding="utf-8")
    drop = tmp_path / "managed-settings.d"
    drop.mkdir()
    (drop / "20.json").write_text("{broken", encoding="utf-8")
    (drop / "10.json").write_text("[]", encoding="utf-8")
    (drop / "30.json").write_bytes(b"\xff\xfe\x00")
    (drop / "note.txt").write_text("{}", encoding="utf-8")
    assert cs.managed(tmp_path, lambda: [("HKCU policy", '{"b": 2}')]) == [("managed-settings.json", {"a": 1}), ("10.json", None), ("20.json", None), ("30.json", None), ("HKCU policy", {"b": 2})]


def test_nothing_there(tmp_path):
    assert cs.managed(tmp_path / "none", lambda: []) == []


def test_the_registry_is_read_in_both_hives(monkeypatch):
    class Key:
        def __init__(self, hive): self.hive = hive
        def __enter__(self): return self
        def __exit__(self, *a): return False
    def open_key(hive, name):
        if hive == "LM":
            raise FileNotFoundError(name)
        assert name == r"SOFTWARE\Policies\ClaudeCode"
        return Key(hive)
    monkeypatch.setitem(sys.modules, "winreg", types.SimpleNamespace(HKEY_LOCAL_MACHINE="LM", HKEY_CURRENT_USER="CU", OpenKey=open_key, QueryValueEx=lambda key, name: ('{"x": 1}', 1) if name == "Settings" else None))
    assert cs.registry_values() == [("HKCU policy", '{"x": 1}')]
    monkeypatch.setitem(sys.modules, "winreg", None)
    assert cs.registry_values() == []


def test_the_permissions_check_looks_at_managed_settings(monkeypatch, tmp_path):
    spec = importlib.util.spec_from_file_location("ccp_managed", ROOT / "checks" / "check_claude_code_permissions.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for name, value in (("USER_SETTINGS_PATHS", []), ("find_project_settings", lambda p: []), ("installed_version", lambda: None), ("latest_version", lambda: None), ("is_admin", lambda: False)):
        monkeypatch.setattr(mod, name, value)
    monkeypatch.setattr(mod.shutil, "which", lambda n: "claude")
    monkeypatch.setattr(mod.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(mod.claude_settings, "managed", lambda: [("HKCU policy", json.loads('{"permissions": {"defaultMode": "bypassPermissions"}}')), ("10.json", None)])
    r = mod.run({})
    assert r.status == "FAIL" and any("managed:HKCU policy" in d for d in r.details) and "Managed settings could not be read: 10.json" in r.details
