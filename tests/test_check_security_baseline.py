"""
Tests for checks/check_security_baseline.py - Is something actually protecting this PC? No PowerShell is run here: the verdict is a pure
function of a snapshot, and the collector is given a fake runner.
"""

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

_spec = importlib.util.spec_from_file_location("check_security_baseline", ROOT / "checks" / "check_security_baseline.py")
sb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sb)

FW_ON = [{"name": n, "enabled": True} for n in ("Domain", "Private", "Public")]
THIRD_PARTY_ON, THIRD_PARTY_STALE, DEFENDER_OFF, DEFENDER_ON = 266240, 266256, 393472, 397568     # 0x41000, 0x41010, 0x60100, 0x61000


def defender(mode="Normal", realtime=True, antivirus=True, tamper=True, age=0, **extra):
    return {"mode": mode, "antivirus": antivirus, "realtime": realtime, "tamper": tamper, "signature_age": age, "service": True, **extra}


def snap(d=None, products=None, firewall=FW_ON, firewalls=None):
    out = {"defender": d if d is not None else defender(), "products": products or [], "firewall": firewall, "firewalls": firewalls or []}
    return out


def verdict(s, age=3):
    return sb.evaluate(s, age)


# ---- decoding the Security Center number (a hint) --------------------------------------------------------------------------------

@pytest.mark.parametrize("state, realtime, signatures", [
    (THIRD_PARTY_ON, "on", "current"), (THIRD_PARTY_STALE, "on", "out of date"), (DEFENDER_OFF, "off", "current"), (DEFENDER_ON, "on", "current"),
    (0x42000, "snoozed", "current"), (0x43000, "expired", "current"), (0x4F000, "unknown", "current"), ("x", "unknown", "unknown"), (None, "unknown", "unknown")])
def test_product_state_decoding(state, realtime, signatures):
    assert sb.decode_state(state) == {"realtime": realtime, "signatures": signatures}


# ---- the verdict -------------------------------------------------------------------------------------------------------------

def test_defender_active_with_tamper_protection_and_fresh_signatures_passes():
    status, message, details, _ = verdict(snap(products=[{"name": "Windows Defender", "state": DEFENDER_ON}]))
    assert status == "PASS" and "Microsoft Defender (active)" in message and "Windows Firewall on in all profiles" in message and details == [message.replace("Protection active: ", "")]


def test_this_pcs_state_with_another_antivirus_primary_and_defender_passive_passes_and_says_who_protects():
    s = snap(defender(mode="SxS Passive Mode", realtime=False), [{"name": "Windows Defender", "state": DEFENDER_OFF}, {"name": "ExampleAV", "state": THIRD_PARTY_ON}])
    status, message, _d, _r = verdict(s)
    assert status == "PASS" and "ExampleAV (real-time on)" in message and "sxs passive mode" in message and "Defender (active)" not in message


def test_after_the_third_party_product_is_gone_and_defender_stays_passive_it_fails():
    s = snap(defender(mode="Passive Mode", realtime=False), [{"name": "Windows Defender", "state": DEFENDER_OFF}])
    status, message, details, remediation = verdict(s)
    assert status == "FAIL" and "No antivirus is actively protecting" in message and details[0].startswith("[!]") and "restart" in remediation


def test_defender_real_time_off_with_no_other_product_fails():
    assert verdict(snap(defender(realtime=False)))[0] == "FAIL"
    assert verdict(snap(defender(antivirus=False)))[0] == "FAIL"


def test_a_product_that_is_snoozed_or_expired_does_not_count_as_protecting():
    s = snap(defender(mode="Passive Mode", realtime=False), [{"name": "SomeAV", "state": 0x42000}])
    assert verdict(s)[0] == "FAIL"
    s = snap(defender(mode="Passive Mode", realtime=False), [{"name": "SomeAV", "state": 0x43000}])
    assert verdict(s)[0] == "FAIL"


def test_a_third_party_product_that_is_on_makes_a_defender_that_is_off_acceptable():
    assert verdict(snap(defender(realtime=False), [{"name": "SomeAV", "state": THIRD_PARTY_ON}]))[0] == "PASS"


def test_tamper_protection_off_warns_only_when_defender_is_the_active_engine():
    status, _m, details, _r = verdict(snap(defender(tamper=False)))
    assert status == "WARN" and any("Tamper Protection is off" in d and d.startswith("[~]") for d in details)
    passive = snap(defender(mode="SxS Passive Mode", realtime=False, tamper=False), [{"name": "ExampleAV", "state": THIRD_PARTY_ON}])
    assert verdict(passive)[0] == "PASS"


def test_old_defender_signatures_warn_at_the_limit_plus_one_and_not_at_the_limit():
    assert verdict(snap(defender(age=3)), 3)[0] == "PASS"
    status, _m, details, _r = verdict(snap(defender(age=4)), 3)
    assert status == "WARN" and any("4 day(s) old (limit 3)" in d for d in details)
    assert verdict(snap(defender(age=4)), 7)[0] == "PASS"


def test_a_third_party_product_out_of_date_or_snoozed_warns_as_a_hint():
    out_of_date = snap(defender(mode="Passive Mode", realtime=False), [{"name": "ExampleAV", "state": THIRD_PARTY_STALE}])
    status, _m, details, _r = verdict(out_of_date)
    assert status == "WARN" and any("ExampleAV" in d and "out of date" in d and "hint" in d for d in details)


def test_a_firewall_profile_that_is_off_warns_unless_another_firewall_is_registered_as_on():
    off = [{"name": "Domain", "enabled": True}, {"name": "Private", "enabled": True}, {"name": "Public", "enabled": False}]
    status, _m, details, _r = verdict(snap(firewall=off))
    assert status == "WARN" and any("off for: Public" in d for d in details)
    other = [{"name": "Windows Firewall", "state": THIRD_PARTY_ON}, {"name": "ExampleFW", "state": THIRD_PARTY_ON}]
    assert verdict(snap(firewall=off, firewalls=other))[0] == "PASS"
    only_windows = [{"name": "Windows Firewall", "state": THIRD_PARTY_ON}]
    assert verdict(snap(firewall=off, firewalls=only_windows))[0] == "WARN"


def test_missing_parts_do_not_invent_a_failure():
    s = snap(firewall=None)
    s["firewall_error"] = "CimException"
    status, message, _d, _r = verdict(s)
    assert status == "PASS" and "firewall state unknown" in message
    s = {"defender": {"error": "CimException"}, "products": [{"name": "Windows Defender", "state": DEFENDER_ON}], "firewall": FW_ON}
    assert verdict(s)[0] == "PASS"                                         # Defender's cmdlet failed but Security Center says it is on
    s = {"defender": {"error": "CimException"}, "products": [{"name": "Windows Defender", "state": DEFENDER_OFF}], "firewall": FW_ON}
    assert verdict(s)[0] == "FAIL"


def test_nothing_readable_is_an_error_not_a_pass_or_a_fail():
    status, message, details, _r = verdict({"defender": {"error": "AccessDenied"}, "products_error": "AccessDenied", "firewall_error": "AccessDenied"})
    assert status == "ERROR" and "could not be asked" in message and any("products_error" in d for d in details)
    assert verdict({})[0] == "ERROR"


def test_every_problem_line_starts_with_a_marker_the_history_understands():
    from history import MARKERS
    for s in (snap(defender(tamper=False, age=9)), snap(defender(realtime=False))):
        _st, _m, details, _r = verdict(s)
        assert all(any(line.startswith(m) for m in MARKERS) for line in details if line.startswith("["))


# ---- collecting ----------------------------------------------------------------------------------------------------------------

def test_parse_ignores_noise_before_the_json_and_rejects_junk():
    assert sb.parse('WARNING: something\n{"defender": {}}') == {"defender": {}}
    assert sb.parse("") is None and sb.parse("no json") is None and sb.parse("{broken") is None and sb.parse("[1]") is None


def test_collect_drops_psmodulepath_even_when_it_is_set(monkeypatch):
    monkeypatch.setenv("PSModulePath", "C:\\Program Files\\PowerShell\\7\\Modules")
    seen = {}
    sb.collect(5, run=lambda args, **kw: seen.update(kw) or SimpleNamespace(stdout="{}"))
    assert all(k.upper() != "PSMODULEPATH" for k in seen["env"])


def test_collect_runs_one_fixed_hidden_command_and_returns_none_when_it_fails():
    calls = []

    def fake(args, **kw):
        calls.append((args, kw))
        return SimpleNamespace(stdout=json.dumps({"defender": {}}), returncode=0)
    assert sb.collect(12, run=fake) == {"defender": {}}
    args, kw = calls[0]
    assert args[:4] == ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"] and args[4] is sb.SCRIPT and kw["timeout"] == 12
    assert all(k.upper() != "PSMODULEPATH" for k in kw["env"])                    # PowerShell 7's module path would break Windows PowerShell 5.1

    def boom(args, **kw):
        raise TimeoutError
    assert sb.collect(1, run=boom) is None


def test_the_script_only_reads():
    verbs = {w.split("-")[0] for w in sb.SCRIPT.replace("(", " ").replace("|", " ").split() if "-" in w and w[0].isupper()}
    assert verbs <= {"Get", "ForEach", "ConvertTo"}, verbs
    assert "Set-" not in sb.SCRIPT and "Remove-" not in sb.SCRIPT and "Start-" not in sb.SCRIPT and "Invoke-" not in sb.SCRIPT


def test_the_answer_is_cached_for_the_cache_age_and_zero_means_always_ask():
    sb._cache.update(at=None, snapshot=None)
    calls = []
    clock = {"t": 100.0}
    collector = lambda timeout: calls.append(timeout) or {"defender": {}}      # noqa: E731
    cfg = {**sb.DEFAULTS}
    sb.snapshot(cfg, collector, lambda: clock["t"]); sb.snapshot(cfg, collector, lambda: 100.0 + 899)
    assert len(calls) == 1
    sb.snapshot(cfg, collector, lambda: 100.0 + 900)
    assert len(calls) == 2
    cfg0 = {**sb.DEFAULTS, "max_cache_age_seconds": 0}
    sb.snapshot(cfg0, collector, lambda: 2000.0); sb.snapshot(cfg0, collector, lambda: 2000.0)
    assert len(calls) == 4
    sb._cache.update(at=None, snapshot=None)


def test_a_failed_query_is_not_cached(monkeypatch):
    sb._cache.update(at=None, snapshot=None)
    n = {"c": 0}
    def collector(timeout):
        n["c"] += 1
        return None
    sb.snapshot({**sb.DEFAULTS}, collector, lambda: 1.0); sb.snapshot({**sb.DEFAULTS}, collector, lambda: 2.0)
    assert n["c"] == 2


def test_run_gives_skip_off_windows_error_without_an_answer_and_a_verdict_with_one(monkeypatch):
    monkeypatch.setattr(sb.os, "name", "posix")
    assert sb.run({}).status == "SKIP"
    monkeypatch.setattr(sb.os, "name", "nt")
    sb._cache.update(at=None, snapshot=None)
    monkeypatch.setattr(sb, "collect", lambda timeout, run=None: None)
    assert sb.run({}).status == "ERROR"
    monkeypatch.setattr(sb, "collect", lambda timeout, run=None: snap(products=[{"name": "Windows Defender", "state": DEFENDER_ON}]))
    sb._cache.update(at=None, snapshot=None)
    r = sb.run({"checks": {"security_baseline": {"severity": "MEDIUM"}}})
    assert r.status == "PASS" and r.severity == "MEDIUM" and r.check_id == "security_baseline"
    sb._cache.update(at=None, snapshot=None)
