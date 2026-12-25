"""
Tests for checks/check_security_baseline.py - Is something actually protecting this PC? No PowerShell is run here: the verdict is a pure
function of a snapshot, and the collector is given a fake runner.
"""


import pytest
from tests.support import load_check


sb = load_check("security_baseline")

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

def test_the_script_only_reads():
    verbs = {w.split("-")[0] for w in sb.SCRIPT.replace("(", " ").replace("|", " ").split() if "-" in w and w[0].isupper()}
    assert verbs <= {"Get", "ForEach", "ConvertTo"}, verbs
    assert "Set-" not in sb.SCRIPT and "Remove-" not in sb.SCRIPT and "Start-" not in sb.SCRIPT and "Invoke-" not in sb.SCRIPT


def test_run_gives_skip_off_windows_error_without_an_answer_and_a_verdict_with_one(monkeypatch):
    monkeypatch.setattr(sb.os, "name", "posix")
    assert sb.run({}).status == "SKIP"
    monkeypatch.setattr(sb.os, "name", "nt")
    monkeypatch.setattr(sb.WINDOWS, "answer", lambda cfg: None)
    assert sb.run({}).status == "ERROR"
    monkeypatch.setattr(sb.WINDOWS, "answer", lambda cfg: snap(products=[{"name": "Windows Defender", "state": DEFENDER_ON}]))
    r = sb.run({"checks": {"security_baseline": {"severity": "MEDIUM"}}})
    assert r.status == "PASS" and r.severity == "MEDIUM" and r.check_id == "security_baseline"


# ---- what the words on the card rest on

@pytest.mark.parametrize("change", [{"mode": "Passive Mode"}, {"mode": "SxS Passive Mode"}, {"mode": "EDR Block Mode"}, {"antivirus": False}, {"realtime": False}])
def test_a_defender_that_does_not_protect_is_described(change):
    status, _message, details, _r = verdict(snap(defender(**change)))
    assert status == "FAIL"
    on = lambda name: "on" if defender(**change)[name] else "off"
    assert details == [f"[!] Defender: mode {defender(**change)['mode']!r}, real-time {on('realtime')}, antivirus {on('antivirus')}", "[!] Other products: no other product registered"]


def test_the_products_that_do_not_protect_are_named():
    _s, _m, details, _r = verdict(snap(defender(realtime=False), [{"name": "Windows Defender", "state": DEFENDER_OFF}, {"name": "OldAV", "state": 0x43000}]))
    assert details[1] == "[!] Other products: OldAV (real-time expired)"


@pytest.mark.parametrize("firewall, firewalls, words", [
    (None, None, "firewall state unknown"), (FW_ON, None, "Windows Firewall on in all profiles"), ([{"name": "Public", "enabled": False}], [{"name": "OtherWall", "state": THIRD_PARTY_ON}], "another firewall is on"),
    ([{"name": "Public", "enabled": False}], [{"name": "Windows Firewall", "state": THIRD_PARTY_ON}], "firewall partly off"), ([{"name": "Public", "enabled": False}], [{"name": "OtherWall", "state": DEFENDER_OFF}], "firewall partly off")])
def test_what_is_said_about_the_firewall(firewall, firewalls, words):
    status, _message, details, _r = verdict(snap(firewall=firewall, firewalls=firewalls))
    assert details[-1].endswith(f"; {words}") and (status == "WARN") is (words == "firewall partly off")


