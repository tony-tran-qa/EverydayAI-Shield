"""PC settings: rules about Windows settings, and the check that compares them. The values here are invented; the last test reads this PC when it is Windows."""
import importlib.util
import os
import sys
import types
from pathlib import Path

import pytest

import process_utils
from bulletins import __main__ as cli
from bulletins import inventory, rules
from bulletins.rules import RuleError, make

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_pc_settings", ROOT / "checks" / "check_pc_settings.py")
pc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pc)
NAME = r"HKLM\SYSTEM\Example|Start"
RIGHT = {"disk-encryption": "1", "secure-boot": "1", "sign-in-process": "2", "memory-integrity": "1", "uac": "1", "uac-question": "5"}


def rule(**more):
    return make(**{"id": "x", "kind": "setting", "name": NAME, "title": "t", "close": "c", "good": ["4", "Off"], **more})


class Here:
    """Settings by the id of the rule; one that is not in it is not set."""
    def __init__(self, **values):
        self.values, self.names = {**RIGHT, **{k.replace("_", "-"): v for k, v in values.items()}}, {r.name: r.id for r in pc.settings()}

    def setting(self, name):
        value = self.values.get(self.names[name])
        if isinstance(value, Exception):
            raise value
        return value


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setattr(pc, "on_windows", lambda: True)
    monkeypatch.setattr(pc, "STATE", tmp_path / "history" / "s.json")

    def go(**values):
        monkeypatch.setattr(pc.inventory, "Inventory", lambda: Here(**values))
        return pc.run({"checks": {}})
    return go


# ---- the rule

@pytest.mark.parametrize("value, missing, found", [("4", "wrong", ""), ("OFF ", "wrong", ""), ("2", "wrong", "Start is 2"), (None, "wrong", "Start is not set"), (None, "right", ""), (None, "unknown", ""),
                                                   ("2", "right", "Start is 2"), ("2", "unknown", "Start is 2"), ("9" * 99, "wrong", "Start is " + "9" * 80), ("", "wrong", "Start is ")])
def test_a_setting_applies_when_it_is_not_right(value, missing, found):
    assert rules.applies(rule(missing=missing), types.SimpleNamespace(setting=lambda _n: value)) == found


@pytest.mark.parametrize("change", [{"good": []}, {"missing": "maybe"}, {"name": "HKCR\\x|y"}, {"name": r"HKLM\SYSTEM\Example"}, {"name": r"HKLM\SYSTEM\|Start"}, {"name": "HKLM\\a|b|c"}, {"name": r"HKLM\a|b\c"},
                                    {"kind": "port", "name": "80"}, {"good": [4]}])
def test_a_rule_that_is_not_right_is_refused(change):
    with pytest.raises(RuleError):
        rule(**change)


def test_an_old_file_of_rules_still_works_and_a_setting_is_kept(tmp_path):
    store = rules.Store(tmp_path)
    store.path.write_text('{"version": 1, "rules": [{"id": "p", "kind": "port", "name": "80", "title": "t", "close": "c"}]}')
    old = store.load()
    store.save([*old, rule(missing="unknown")])
    assert store.load() == [*old, rule(missing="unknown")] and old[0].what != rule().what and rule().what != rule(missing="right").what != rule(good=["1"], missing="right").what


def test_a_setting_of_ones_own(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert cli.main(["add", "--setting", NAME, "--good", "4", "--good", "3", "--missing", "right", "--title", "Switch it off"]) == 0
    (r,) = rules.Store().load()
    assert (r.kind, r.good, r.missing, r.state) == ("setting", ("4", "3"), "right", "draft") and r.close == r"Set HKLM\SYSTEM\Example, value Start to 4 or 3."
    assert cli.main(["add", "--setting", NAME, "--title", "No value"]) == 1 and "with the values that are right" in capsys.readouterr().err


# ---- reading Windows

class Registry(types.ModuleType):
    HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, KEY_READ, KEY_WOW64_64KEY = "LM", "CU", 1, 256

    def __init__(self, values):
        super().__init__("winreg")
        self.values, self.asked = values, []

    def OpenKey(self, root, path, _zero, access):
        self.asked.append((root, path, access))
        if not any(k[:2] == (root, path) for k in self.values):
            raise FileNotFoundError
        import contextlib
        return contextlib.nullcontext((root, path))

    def QueryValueEx(self, key, name):
        if (*key, name) not in self.values:
            raise FileNotFoundError
        if isinstance(self.values[(*key, name)], Exception):
            raise self.values[(*key, name)]
        return self.values[(*key, name)], 4


def test_a_setting_is_read_as_text(monkeypatch):
    reg = Registry({("LM", r"SYSTEM\Example", "Start"): 4, ("CU", "Mine", "Name"): "Text", ("LM", "Shut", "x"): PermissionError()})
    monkeypatch.setitem(sys.modules, "winreg", reg)
    here = inventory.Inventory()
    assert [here.setting(n) for n in (NAME, r"HKCU\Mine|Name", r"HKLM\SYSTEM\Example|Other", r"HKLM\Nowhere|x")] == ["4", "Text", None, None]
    assert reg.asked[0] == ("LM", r"SYSTEM\Example", 257)
    with pytest.raises(PermissionError):
        here.setting(r"HKLM\Shut|x")


# ---- the check

def test_a_pc_with_everything_right(run):
    r = run()
    assert (r.status, r.message) == ("PASS", "11 Windows settings are right") and "right: disk encryption" in r.details


def test_what_is_wrong_is_said_with_what_to_do(run):
    r = run(disk_encryption="0", remote_desktop="0")
    assert (r.status, r.message) == ("WARN", "2 Windows setting(s) are not as they should be")
    assert r.details[0].startswith("[~] The Windows drive is not encrypted") and "(BootStatus is 0). Settings, Privacy & security" in r.details[0] and "Remote Desktop: off" in r.remediation


def test_what_attackers_switch_on_is_a_fail_and_cannot_be_acknowledged(run):
    r = run(password_in_memory="1")
    assert r.status == "FAIL" and r.details[0].startswith("[!] Windows keeps your password")
    assert pc.acknowledge({}) == [] and run(password_in_memory="1").status == "FAIL"


def test_what_windows_does_not_show_is_never_called_right(run):
    r = run(secure_boot=None, sign_in_process=None)
    assert (r.status, r.message) == ("PASS", "9 Windows settings are right, 2 not known") and any(d.startswith("not known: secure boot. Windows has no value") for d in r.details)


def test_acknowledged_until_the_value_changes(run):
    run(uac_question="0", secure_boot="0")
    assert len(pc.acknowledge({})) == 2 and pc.acknowledge({}) == []
    r = run(uac_question="0", secure_boot="0")
    assert (r.status, r.message) == ("PASS", "9 Windows settings are right, 2 acknowledged") and any(d.startswith("acknowledged: Secure Boot is off") for d in r.details)
    r = run(uac_question="0", secure_boot="0", remote_desktop="0")
    assert r.message.startswith("1 Windows") and sum(d.startswith("acknowledged") for d in r.details) == 2
    assert run(uac_question="7", secure_boot="0").message.startswith("1 Windows")
    run()
    pc.acknowledge({})                                                                 # it is right again: wrong once more is told once more
    assert run(secure_boot="0").status == "WARN"
    pc.STATE.write_text("[]")
    assert run(secure_boot="0").status == "WARN"


def test_what_cannot_be_read_is_told_to_the_engine(run):
    missed = process_utils.start_looking()
    r = run(uac=PermissionError())
    assert r.status == "PASS" and missed == ["uac: not readable"] and not any("uac" in d and "question" not in d for d in r.details)
    every = {r.id.replace("-", "_"): PermissionError() for r in pc.settings()}
    assert run(**every).status == "ERROR"


@pytest.mark.parametrize("text", ["", "[[setting]]\nid = 'x'\n", "not toml [", "setting = 3", "[[setting]]\nid = 'x'\nname = 'HKLM\\a|b'\ntitle = 't'\nclose = 'c'\ngood = ['1']\nwrong = 1\n"])
def test_a_damaged_list_is_an_error(run, tmp_path, monkeypatch, text):
    (tmp_path / "l.toml").write_text(text)
    monkeypatch.setattr(pc, "LIST", tmp_path / "l.toml")
    assert run().status == "ERROR"
    monkeypatch.setattr(pc, "LIST", tmp_path / "gone.toml")
    assert run().status == "ERROR"


def test_the_list_itself():
    every = pc.settings()
    assert len({r.id for r in every}) == len(every) == 11 and [r.id for r in every if r.urgent] == ["password-in-memory"]


def test_only_on_windows(monkeypatch):
    monkeypatch.setattr(pc, "on_windows", lambda: False)
    assert pc.run({}).status == "SKIP"


@pytest.mark.skipif(os.name != "nt", reason="Windows only")
def test_this_pc_can_be_read(tmp_path, monkeypatch):
    monkeypatch.setattr(pc, "STATE", tmp_path / "s.json")
    wrong, unknown, closed, right = pc.look(inventory.Inventory())
    assert not closed and len(wrong) + len(unknown) + len(right) == 11 and right
