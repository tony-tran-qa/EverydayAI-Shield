"""
Tests for checks/check_download_gates.py - are the Windows protections that stop a bad download or attachment on?
No PowerShell is run here: the verdict is a pure function of a snapshot, and the collector is given a fake runner.
"""

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

_spec = importlib.util.spec_from_file_location("check_download_gates", ROOT / "checks" / "check_download_gates.py")
dg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dg)

EMAIL, JSVBS, PREVALENCE, OBFUSCATED, OFFICE = dg.DEFAULT_ASR


def defender(mode="Normal", realtime=True, antivirus=True):
    return {"mode": mode, "antivirus": antivirus, "realtime": realtime}


def prefs(**over):
    base = {"maps": 2, "consent": 1, "bafs_off": False, "ioav_off": False, "behavior_off": False, "script_off": False, "asr_ids": [], "asr_actions": []}
    base.update(over)
    return base


def windows(**over):
    base = {"save_zone": None, "smartscreen": "Warn", "smartscreen_policy": None}
    base.update(over)
    return base


def snap(d=None, p=None, w=None):
    return {"defender": d if d is not None else defender(), "prefs": p if p is not None else prefs(), "windows": w if w is not None else windows()}


def asr(**modes):
    ids = [EMAIL, JSVBS, PREVALENCE, OBFUSCATED, OFFICE]
    return prefs(asr_ids=ids, asr_actions=[modes.get(n, 1) for n in ("email", "jsvbs", "prevalence", "obfuscated", "office")])


# ---- Windows gates (any antivirus) -----------------------------------------------------------------------------------------

def test_everything_on_is_a_pass():
    status, message, _d, _r = dg.evaluate(snap(p=asr()))
    assert status == "PASS" and "Defender's gates on" in message


def test_the_mark_of_the_web_policy_set_to_1_warns_with_the_high_marker():
    status, _m, details, remediation = dg.evaluate(snap(w=windows(save_zone=1)))
    assert status == "WARN" and details[0].startswith("[!]") and "SaveZoneInformation" in details[0] and "SaveZoneInformation" in remediation


@pytest.mark.parametrize("value", [None, 0, 2, "2"])
def test_other_values_of_the_mark_of_the_web_policy_do_not_warn(value):
    assert dg.evaluate(snap(w=windows(save_zone=value)))[0] == "PASS"


def test_smartscreen_off_in_explorer_or_by_policy_warns_and_other_text_does_not():
    assert dg.evaluate(snap(w=windows(smartscreen="Off")))[0] == "WARN"
    assert dg.evaluate(snap(w=windows(smartscreen=" off ")))[0] == "WARN"
    assert dg.evaluate(snap(w=windows(smartscreen_policy=0)))[0] == "WARN"
    assert dg.evaluate(snap(w=windows(smartscreen="RequireAdmin", smartscreen_policy=1)))[0] == "PASS"
    assert dg.evaluate(snap(w=windows(smartscreen=None)))[0] == "PASS"


def test_windows_gates_warn_even_when_another_antivirus_is_active():
    status, _m, details, _r = dg.evaluate(snap(d=defender(mode="Passive"), w=windows(save_zone=1)))
    assert status == "WARN" and details[0].startswith("[!]")


# ---- Defender gates (only when Defender is the active engine) --------------------------------------------------------------

@pytest.mark.parametrize("over,needle", [
    ({"maps": 0}, "cloud protection is off"),
    ({"consent": 0}, "always prompt"),
    ({"consent": 2}, "never send"),
    ({"bafs_off": True}, "block at first sight is switched off"),
    ({"ioav_off": True}, "downloaded files and attachments"),
    ({"behavior_off": True}, "behaviour monitoring"),
    ({"script_off": True}, "script scanning"),
])
def test_each_defender_gate_warns_when_defender_is_active(over, needle):
    status, _m, details, remediation = dg.evaluate(snap(p=asr(**{}) | over))
    assert status == "WARN" and any(needle in x for x in details) and remediation


@pytest.mark.parametrize("over", [{"maps": 1}, {"maps": 2}, {"consent": 1}, {"consent": 3}])
def test_good_cloud_and_sample_values_do_not_warn(over):
    assert dg.evaluate(snap(p=asr() | over))[0] == "PASS"


@pytest.mark.parametrize("mode", ["Passive", "SxS Passive Mode", "EDR Block Mode"])
def test_defender_gates_are_not_enforced_in_a_passive_mode_and_only_listed(mode):
    status, message, details, _r = dg.evaluate(snap(d=defender(mode=mode), p=prefs(maps=0, ioav_off=True)))
    assert status == "PASS" and "not enforced now" in message
    assert any("not the active engine" in x for x in details)
    assert any("would warn" in x and "cloud protection is off" in x for x in details)      # what will apply when Defender takes over


def test_realtime_off_or_antivirus_off_means_defender_is_not_active():
    assert dg.evaluate(snap(d=defender(realtime=False), p=prefs(maps=0)))[0] == "PASS"
    assert dg.evaluate(snap(d=defender(antivirus=False), p=prefs(maps=0)))[0] == "PASS"
    assert dg.defender_active({"error": "X"}) is False and dg.defender_active({}) is False and dg.defender_active(None) is False


def test_defender_error_is_a_note_not_a_warning():
    status, _m, details, _r = dg.evaluate(snap(p={"error": "CommandNotFoundException"}))
    assert status == "PASS" and any("could not be read" in x for x in details)


# ---- ASR rules ----------------------------------------------------------------------------------------------------------------

def test_asr_rules_are_notes_by_default_and_counted():
    status, _m, details, _r = dg.evaluate(snap(p=asr(email=0, prevalence=2)))
    assert status == "PASS"
    assert "ASR rules in block or warn mode: 3 of 5" in details[0]
    assert any("is off" in x and "email client" in x for x in details) and any("is audit" in x and "prevalence" in x for x in details)


def test_require_asr_turns_off_and_audit_rules_into_warnings_but_block_and_warn_are_fine():
    status, _m, details, _r = dg.evaluate(snap(p=asr(email=0, prevalence=2, office=6)), require_asr=True)
    assert status == "WARN" and len([x for x in details if x.startswith("[~] ASR rule")]) == 2
    assert dg.evaluate(snap(p=asr(office=6)), require_asr=True)[0] == "PASS"


def test_a_rule_that_is_missing_counts_as_not_configured_and_guids_compare_in_any_case():
    s = snap(p=prefs(asr_ids=[EMAIL.upper()], asr_actions=[1]))
    status, _m, details, _r = dg.evaluate(s, require_asr=True)
    assert status == "WARN" and "ASR rules in block or warn mode: 1 of 5" in " ".join(details)
    assert sum("not configured" in x for x in details) == 4


def test_one_rule_returned_as_a_scalar_by_powershell_is_read_as_a_list_of_one():
    assert dg.asr_states({"asr_ids": EMAIL, "asr_actions": 1}) == {EMAIL: 1}
    assert dg.asr_states({}) == {}
    assert dg.asr_states({"asr_ids": [EMAIL, JSVBS], "asr_actions": [1]}) == {EMAIL: 1}       # lists that do not line up are cut, never shifted


def test_the_rule_list_can_be_changed_in_the_config():
    status, _m, details, _r = dg.evaluate(snap(p=asr()), asr_rules=[EMAIL])
    assert status == "PASS" and "1 of 1" in details[0]


def test_asr_mode_numbers_follow_microsoft():
    assert dg.ASR_MODES == {0: "off", 1: "block", 2: "audit", 5: "not configured", 6: "warn"} and dg.ASR_ON == (1, 6)


# ---- errors, parsing, collecting, running -----------------------------------------------------------------------------------

def test_a_snapshot_without_windows_data_is_an_error():
    assert dg.evaluate({"defender": defender(), "prefs": prefs()})[0] == "ERROR"


def test_parse_ignores_noise_before_the_json_and_bad_json():
    assert dg.parse('banner\n{"a": 1}') == {"a": 1}
    assert dg.parse("") is None and dg.parse("no json") is None and dg.parse("{broken") is None and dg.parse("[1, 2]") is None


def test_collect_runs_one_fixed_powershell_call_without_the_module_path(monkeypatch):
    monkeypatch.setenv("PSModulePath", "C:\\pwsh7\\Modules")
    seen = {}

    def runner(cmd, **kw):
        seen.update(cmd=cmd, env=kw.get("env"), timeout=kw.get("timeout"))
        return SimpleNamespace(stdout=json.dumps(snap()))

    got = dg.collect(7, run=runner)
    assert got["windows"] and seen["cmd"][-1] == dg.SCRIPT and seen["timeout"] == 7
    assert "PSMODULEPATH" not in {k.upper() for k in seen["env"]}


def test_collect_returns_none_when_the_call_fails():
    def boom(cmd, **kw):
        raise OSError("blocked")
    assert dg.collect(1, run=boom) is None
    assert dg.collect(1, run=lambda cmd, **kw: SimpleNamespace(stdout="not json")) is None


def test_the_script_only_reads():
    text = dg.SCRIPT.lower()
    for word in ("set-", "add-mp", "remove-", "new-item", "stop-", "start-", "out-file", "invoke-", "reg add", "write"):
        assert word not in text, word
    assert "get-mppreference" in text and "get-itemproperty" in text


def test_snapshot_is_cached_and_a_zero_age_asks_every_time():
    dg._cache.update(at=None, snapshot=None)
    calls = []
    cfg = dict(dg.DEFAULTS)
    clock = iter([0, 10, 2000]).__next__
    collector = lambda t: calls.append(t) or snap()
    dg.snapshot(cfg, collector, clock); dg.snapshot(cfg, collector, clock); dg.snapshot(cfg, collector, clock)
    assert len(calls) == 2                                                    # second call at t=10 is cached, third at t=2000 is past 900
    dg._cache.update(at=None, snapshot=None)
    calls.clear()
    cfg0 = {**dg.DEFAULTS, "max_cache_age_seconds": 0}
    dg.snapshot(cfg0, collector, lambda: 0); dg.snapshot(cfg0, collector, lambda: 0)
    assert len(calls) == 2


def test_a_failed_query_is_not_cached():
    dg._cache.update(at=None, snapshot=None)
    assert dg.snapshot(dict(dg.DEFAULTS), lambda t: None, lambda: 0) is None and dg._cache["snapshot"] is None


def test_run_maps_results_and_severity_and_skips_off_windows(monkeypatch):
    monkeypatch.setattr(dg, "IS_WINDOWS", True)
    monkeypatch.setattr(dg, "snapshot", lambda cfg, *a, **k: snap(w=windows(save_zone=1)))
    r = dg.run({"checks": {"download_gates": {"severity": "HIGH"}}})
    assert r.check_id == "download_gates" and r.status == "WARN" and r.severity == "HIGH" and r.remediation
    monkeypatch.setattr(dg, "snapshot", lambda cfg, *a, **k: None)
    assert dg.run({}).status == "ERROR" and dg.run({}).severity == "MEDIUM"
    monkeypatch.setattr(dg, "IS_WINDOWS", False)
    assert dg.run({}).status == "SKIP"


def test_defender_mode_repeats_the_last_answer_and_asks_nothing(monkeypatch):
    for snapshot, expected in ((None, ""), ({}, ""), ({"defender": {"error": "X", "mode": "Normal"}}, ""), ({"defender": {"mode": None}}, ""), ({"defender": {"mode": "Passive Mode"}}, "Passive Mode")):
        monkeypatch.setitem(dg._cache, "snapshot", snapshot)
        assert dg.defender_mode() == expected
