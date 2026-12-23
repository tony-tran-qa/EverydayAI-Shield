"""Tests for checks/check_python_packages.py. Nothing here touches the machine: installed versions, the clock, pip-audit and the state file are
replaced by fakes and temp folders."""

import importlib.util
import json
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

_spec = importlib.util.spec_from_file_location("check_python_packages", ROOT / "checks" / "check_python_packages.py")
cpp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cpp)

NOW = datetime(2026, 12, 23, 12, 0, 0)
REQS = "# comment\npystray>=0.19.5\nPillow>=13.0.0\npywin32>=312\npytest>=9.2.0\n"


def cfg_for(tmp_path, **own):
    return {"checks": {"python_packages": {"state_file": str(tmp_path / "state.json"), "ignore_file": str(tmp_path / "ign.txt"),
                                           "severity": "MEDIUM", **own}}}


def run(tmp_path, installed, now=NOW, text=REQS, **kw):
    own = kw.pop("own", {})
    return cpp.run(cfg_for(tmp_path, **own), _now=now, _installed=installed, _requirements=text, **kw)


OK = {"pystray": "0.19.5", "pillow": "13.0.0", "pywin32": "312", "pytest": "9.2.0"}


# ---- names, requirements, versions -------------------------------------------------------------

def test_normalize():
    assert cpp.normalize(" Pillow ") == "pillow"
    assert cpp.normalize("Typing_Extensions") == "typing-extensions"
    assert cpp.normalize("a.b__c--d") == "a-b-c-d"


def test_parse_requirements():
    text = ("# header\n\npystray>=0.19.5\nPillow >= 13.0.0  # tray icon\nrequests[socks]==2.32.0 ; python_version>='3.8'\nsix\n"
            "-r other.txt\n--index-url https://example.org/simple\ngit+https://example.org/x.git\nfoo~=1.4\nPyStray>=9\n")
    got = dict(cpp.parse_requirements(text))
    assert got == {"pystray": "0.19.5", "pillow": "13.0.0", "requests": "2.32.0", "six": "", "foo": "1.4"}
    assert [n for n, _ in cpp.parse_requirements(text)][0] == "pystray"       # the first line wins for a repeated name, order kept


def test_parse_requirements_junk_and_empty():
    assert cpp.parse_requirements("") == []
    assert cpp.parse_requirements(None) == []
    assert cpp.parse_requirements("   \n#only\n") == []
    assert cpp.parse_requirements("!!!\n===1\n") == []


def test_version_key_and_compare():
    assert cpp.version_key("13.0.0") == (13, 0, 0)
    assert cpp.version_key("v2.1") == (2, 1)
    assert cpp.version_key("13.0.0rc1") == (13, 0, 0)
    assert cpp.version_key("") == () and cpp.version_key(None) == () and cpp.version_key("abc") == ()
    assert cpp.compare("13.1.0", "13.0.0") == 1
    assert cpp.compare("13.0.0", "13.1.0") == -1
    assert cpp.compare("13.0", "13.0.0") == 0
    assert cpp.compare("1.10", "1.9") == 1
    assert cpp.compare("2", "10") == -1
    assert cpp.compare("13.0.0rc1", "13.0.0") == 0
    assert cpp.compare("", "1.0") == -1


def test_watched_names():
    reqs = [("pillow", "13.0.0"), ("pytest", "")]
    assert cpp.watched_names({}, reqs) == ["pillow", "pytest"]
    assert cpp.watched_names({"extra_packages": ["Requests", "pillow", "", "  ", 5, None]}, reqs) == ["pillow", "pytest", "requests"]
    assert cpp.watched_names({"extra_packages": "Requests"}, reqs) == ["pillow", "pytest", "requests"]
    many = [(f"p{i}", "") for i in range(150)]
    assert len(cpp.watched_names({}, many)) == cpp.MAX_WATCHED


# ---- evaluate: what changed --------------------------------------------------------------------

def test_first_run_only_records():
    s = cpp.new_state()
    assert cpp.evaluate(s, {"a": "1.0", "b": ""}, NOW) == []
    assert s["versions"] == {"a": "1.0", "b": ""} and s["pending"] == []
    assert s["history"] == [{"at": "2026-12-23 12:00:00", "kind": "baseline", "count": 1}]


@pytest.mark.parametrize("old,new,kind", [("1.0", "1.1", "upgraded"), ("1.1", "1.0", "downgraded"), ("1.0", "1.0.post1", "changed"),
                                          ("", "1.0", "installed"), ("1.0", "", "removed")])
def test_each_kind_of_change(old, new, kind):
    s = cpp.new_state()
    cpp.evaluate(s, {"a": old}, NOW)
    ev = cpp.evaluate(s, {"a": new}, NOW + timedelta(hours=1))
    assert [(e["kind"], e["name"], e["old"], e["new"]) for e in ev] == [(kind, "a", old, new)]
    assert s["pending"] == ev and s["versions"] == {"a": new}
    assert s["history"][-1]["kind"] == kind


def test_no_change_no_event_and_event_raised_once():
    s = cpp.new_state()
    cpp.evaluate(s, {"a": "1.0"}, NOW)
    assert cpp.evaluate(s, {"a": "1.0"}, NOW) == []
    assert len(cpp.evaluate(s, {"a": "2.0"}, NOW)) == 1
    assert cpp.evaluate(s, {"a": "2.0"}, NOW) == []                      # the same change is not raised again
    assert len(s["pending"]) == 1


def test_newly_watched_library_is_recorded_without_alert_and_dropped_one_forgotten():
    s = cpp.new_state()
    cpp.evaluate(s, {"a": "1.0", "gone": "3.0"}, NOW)
    assert cpp.evaluate(s, {"a": "1.0", "new": "5.0"}, NOW) == []
    assert s["versions"] == {"a": "1.0", "new": "5.0"} and s["pending"] == []
    ev = cpp.evaluate(s, {"a": "1.0", "new": "6.0"}, NOW)
    assert [e["name"] for e in ev] == ["new"]


def test_events_are_sorted_by_name_and_bounded():
    s = cpp.new_state()
    cpp.evaluate(s, {"b": "1", "a": "1"}, NOW)
    ev = cpp.evaluate(s, {"b": "2", "a": "2"}, NOW)
    assert [e["name"] for e in ev] == ["a", "b"]
    s = cpp.new_state()
    names = [f"p{i:03d}" for i in range(60)]
    cpp.evaluate(s, {n: "1" for n in names}, NOW)
    cpp.evaluate(s, {n: "2" for n in names}, NOW)
    assert len(s["pending"]) == cpp.MAX_PENDING and s["pending"][-1]["name"] == "p059"      # the newest are kept
    assert len(s["history"]) == cpp.KEEP_HISTORY


def test_describe():
    base = {"name": "pillow", "old": "13.0.0", "new": "13.1.0", "at": "2026-12-23 12:00:00"}
    assert cpp.describe({**base, "kind": "upgraded"}) == "pillow 13.0.0 -> 13.1.0 (upgraded) at 2026-12-23 12:00"
    assert "look closer" in cpp.describe({**base, "kind": "downgraded"})
    assert "was removed" in cpp.describe({**base, "kind": "removed"}) and "look closer" in cpp.describe({**base, "kind": "removed"})
    assert "was installed" in cpp.describe({**base, "kind": "installed"}) and "look closer" not in cpp.describe({**base, "kind": "installed"})
    assert "look closer" not in cpp.describe({**base, "kind": "upgraded"}) and "look closer" not in cpp.describe({**base, "kind": "changed"})


def test_below_minimum():
    reqs = [("pillow", "13.0.0"), ("pytest", ""), ("pystray", "0.19.5"), ("pywin32", "312")]
    got = cpp.below_minimum(reqs, {"pillow": "12.9.0", "pytest": "1", "pystray": "", "pywin32": "312"})
    assert got == [{"name": "pillow", "installed": "12.9.0", "minimum": "13.0.0"}]       # no minimum, not installed, equal: all fine
    assert cpp.below_minimum(reqs, {"pillow": "13.0.1"}) == []


def test_acknowledge_state():
    s = cpp.new_state()
    cpp.evaluate(s, {"a": "1"}, NOW)
    cpp.evaluate(s, {"a": "2"}, NOW)
    cleared = cpp.acknowledge_state(s, NOW + timedelta(minutes=5))
    assert len(cleared) == 1 and s["pending"] == []
    assert s["acknowledged"] == [{"at": "2026-12-23 12:05:00", "text": cleared[0]}]
    assert cpp.acknowledge_state(s, NOW) == [] and len(s["acknowledged"]) == 1
    for i in range(70):
        s["pending"] = [{"kind": "upgraded", "name": f"p{i}", "old": "1", "new": "2", "at": "2026-12-23 12:00:00"}]
        cpp.acknowledge_state(s, NOW)
    assert len(s["acknowledged"]) == cpp.KEEP_ACKS


# ---- the audit pieces --------------------------------------------------------------------------

def test_locate_pip_audit():
    yes = lambda p: True                                                # noqa: E731
    no = lambda p: False                                                # noqa: E731
    assert cpp.locate_pip_audit(r"C:\tools\pip-audit.exe", exists=yes) == r"C:\tools\pip-audit.exe"
    assert cpp.locate_pip_audit("/opt/pip-audit", exists=yes) == "/opt/pip-audit"
    assert cpp.locate_pip_audit("pip-audit.exe", exists=yes) is None           # relative: never
    assert cpp.locate_pip_audit(r"C:\tools\pip-audit.exe", exists=no) is None  # configured but missing: no fallback
    got = cpp.locate_pip_audit("", prefix="/py", exists=lambda p: p.replace("\\", "/") == "/py/Scripts/pip-audit.exe")
    assert got.replace("\\", "/") == "/py/Scripts/pip-audit.exe"
    assert cpp.locate_pip_audit("", prefix="/py", exists=no) is None


def test_locate_default_uses_the_running_python(monkeypatch):
    monkeypatch.setattr(cpp.sys, "prefix", "/running/python")
    seen = []
    cpp.locate_pip_audit("", exists=lambda p: seen.append(p) or False)
    assert seen and seen[0].replace("\\", "/") == "/running/python/Scripts/pip-audit.exe"


def test_audit_command():
    cmd = cpp.audit_command("X", ["--ignore-vuln", "CVE-1"])
    assert cmd == ["X", "--local", "--format", "json", "--progress-spinner", "off", "--ignore-vuln", "CVE-1"]
    assert cpp.audit_command("X", []) == ["X", "--local", "--format", "json", "--progress-spinner", "off"]


AUDIT_DICT = {"dependencies": [
    {"name": "Pillow", "version": "13.0.0", "vulns": [{"id": "PYSEC-1", "fix_versions": ["13.1.0"], "aliases": ["CVE-2026-1"]}]},
    {"name": "requests", "version": "2.0", "vulns": [{"id": "PYSEC-2", "fix_versions": ["2.1"]}]},
    {"name": "pytest", "version": "9.2.0", "vulns": []},
    {"name": "pystray", "version": "0.19.5"},
    "junk"], "fixes": []}


def test_parse_audit_dict_shape_keeps_only_watched_vulnerable():
    ok, found, note = cpp.parse_audit(json.dumps(AUDIT_DICT), {"pillow", "pytest", "pystray"})
    assert ok and note == ""
    assert found == [{"name": "pillow", "version": "13.0.0", "ids": ["PYSEC-1"], "fix": ["13.1.0"]}]


def test_parse_audit_list_shape_older_versions():
    ok, found, _ = cpp.parse_audit(json.dumps(AUDIT_DICT["dependencies"][:2]), {"requests"})
    assert ok and [f["name"] for f in found] == ["requests"]


def test_parse_audit_clean_and_bad_input():
    assert cpp.parse_audit('{"dependencies": [], "fixes": []}', {"a"}) == (True, [], "")
    assert cpp.parse_audit("[]", {"a"}) == (True, [], "")
    for bad in ("", "not json", None, "42", '"text"', '{"dependencies": 5}', '{"other": []}'):
        ok, found, note = cpp.parse_audit(bad, {"a"})
        assert not ok and found == [] and note


def test_parse_audit_limits_and_sorting():
    vulns = [{"id": f"PYSEC-{i}", "fix_versions": [f"1.{i}"]} for i in range(12)] + [{"fix_versions": ["9.9"]}, "junk", {"id": "X"}]
    ok, found, _ = cpp.parse_audit(json.dumps([{"name": "a", "version": 3, "vulns": vulns}]), {"a"})
    assert ok and len(found[0]["ids"]) == cpp.SHOWN_IDS and len(found[0]["fix"]) == cpp.SHOWN_FIXES
    assert found[0]["ids"] == [f"PYSEC-{i}" for i in range(10)]                          # the first ten, in the order given
    assert found[0]["fix"] == ["1.0", "1.1", "1.2", "1.3", "1.4"]                          # numerically sorted (1.10 after 1.9), then cut to five
    assert found[0]["version"] == "3"


def test_audit_due():
    assert cpp.audit_due({}, NOW, 24)
    assert cpp.audit_due({"audit": {"at": "garbage", "ok": True}}, NOW, 24)
    at = NOW.strftime(cpp.STAMP)
    assert not cpp.audit_due({"audit": {"at": at, "ok": True}}, NOW + timedelta(hours=23, minutes=59), 24)
    assert cpp.audit_due({"audit": {"at": at, "ok": True}}, NOW + timedelta(hours=24), 24)
    assert not cpp.audit_due({"audit": {"at": at, "ok": False}}, NOW + timedelta(minutes=59), 24)      # a failed audit retries sooner
    assert cpp.audit_due({"audit": {"at": at, "ok": False}}, NOW + timedelta(hours=1), 24)
    assert cpp.audit_due({"audit": {"at": at, "ok": True}}, NOW - timedelta(minutes=1), 24)            # the clock went back
    assert not cpp.audit_due({"audit": {"at": at, "ok": True}}, NOW + timedelta(minutes=30), 0)         # an interval below 1 hour is 1 hour


def fake_runner(code, out="", err="", calls=None):
    def runner(argv, timeout):
        if calls is not None:
            calls.append((argv, timeout))
        return code, out, err
    return runner


def test_run_audit_outcomes():
    prev = {"vulns": [{"name": "old", "version": "1", "ids": ["X"], "fix": []}]}
    good = cpp.run_audit("X", fake_runner(1, json.dumps(AUDIT_DICT)), 30, [], {"pillow"}, prev, NOW)
    assert good["ok"] and [v["name"] for v in good["vulns"]] == ["pillow"] and good["at"] == "2026-12-23 12:00:00" and good["note"] == ""
    clean = cpp.run_audit("X", fake_runner(0, '{"dependencies": []}'), 30, [], {"pillow"}, prev, NOW)
    assert clean["ok"] and clean["vulns"] == []
    for runner, text in ((fake_runner(None), "run or ran out"), (fake_runner(2, "boom"), "exit code 2"), (fake_runner(0, "not json"), "JSON"),
                         (fake_runner(1, ""), "JSON")):
        bad = cpp.run_audit("X", runner, 30, [], {"pillow"}, prev, NOW)
        assert not bad["ok"] and text in bad["note"] and bad["vulns"] == prev["vulns"]          # the last known result is kept
    assert cpp.run_audit("X", fake_runner(None), 30, [], set(), None, NOW)["vulns"] == []


def test_run_audit_passes_command_and_timeout():
    calls = []
    cpp.run_audit("X", fake_runner(0, "[]", calls=calls), 77, ["--ignore-vuln", "CVE-1"], set(), {}, NOW)
    assert calls == [(["X", "--local", "--format", "json", "--progress-spinner", "off", "--ignore-vuln", "CVE-1"], 77)]


def test_ignore_arguments(tmp_path):
    cfg = {"ignore_file": str(tmp_path / "ign.txt")}
    assert cpp.ignore_arguments(cfg, date(2026, 12, 23)) == ([], "")                 # no file: nothing ignored, no complaint
    (tmp_path / "ign.txt").write_text("CVE-2026-137940, GHSA-rr9w-vmjp-9cg9 | 2027-01-31 | " + "x" * 50 + "\n"
                                      "CVE-2025-1111 | 2026-01-01 | " + "y" * 50 + "\n", encoding="utf-8")
    args, note = cpp.ignore_arguments(cfg, date(2026, 12, 23))
    assert args == ["--ignore-vuln", "CVE-2026-137940", "--ignore-vuln", "GHSA-rr9w-vmjp-9cg9"] and note == ""      # the expired one is not passed
    (tmp_path / "ign.txt").write_text("this is not valid\n", encoding="utf-8")
    args, note = cpp.ignore_arguments(cfg, date(2026, 12, 23))
    assert args == [] and "ign.txt could not be read" in note and "nothing is ignored" in note


# ---- state file and reading the machine --------------------------------------------------------

def test_state_round_trip_and_corrupt_file(tmp_path):
    p = tmp_path / "sub" / "s.json"
    assert cpp.load_state(p) == cpp.new_state()
    s = cpp.new_state()
    cpp.evaluate(s, {"a": "1"}, NOW)
    cpp.save_state(p, s)
    assert cpp.load_state(p) == s and not list(p.parent.glob("*.tmp"))
    p.write_text("{broken", encoding="utf-8")
    assert cpp.load_state(p) == cpp.new_state()
    assert not p.exists() and list(p.parent.glob("s.json.bad-*"))                    # kept, never overwritten
    p.write_text('{"something": 1}', encoding="utf-8")
    assert cpp.load_state(p) == cpp.new_state() and len(list(p.parent.glob("s.json.bad-*"))) == 2


def test_state_file_missing_keys_get_defaults(tmp_path):
    p = tmp_path / "s.json"
    p.write_text('{"versions": {"a": "1"}}', encoding="utf-8")
    s = cpp.load_state(p)
    assert s["versions"] == {"a": "1"} and s["pending"] == [] and s["audit"] == {}


def test_installed_versions_reads_real_metadata():
    got = cpp.installed_versions(["pytest", "definitely-not-installed-xyz"])
    assert got["pytest"] and got["definitely-not-installed-xyz"] == ""


def test_read_requirements(tmp_path):
    f = tmp_path / "r.txt"
    f.write_text("a>=1\n", encoding="utf-8")
    assert cpp.read_requirements({"requirements_file": str(f)}) == "a>=1\n"
    assert cpp.read_requirements({"requirements_file": str(tmp_path / "missing.txt")}) == ""
    assert "pytest" in cpp.read_requirements(cpp.DEFAULTS)                           # the default is the app's own requirements.txt


def test_default_runner_never_raises(monkeypatch):
    def boom(*a, **k):
        raise OSError("no")
    monkeypatch.setattr(cpp, "run_hidden", boom)
    assert cpp.default_runner(["x"], 1) == (None, "", "")

    class Done:
        returncode, stdout, stderr = 1, None, None
    monkeypatch.setattr(cpp, "run_hidden", lambda *a, **k: Done())
    assert cpp.default_runner(["x"], 1) == (1, "", "")


# ---- run(): the whole check --------------------------------------------------------------------

def test_first_run_passes_and_records(tmp_path):
    r = run(tmp_path, OK)
    assert r.status == "PASS" and r.check_id == "python_packages" and r.severity == "MEDIUM"
    assert "4 watched, none changed" in r.message
    assert any("pillow 13.0.0" in d for d in r.details)
    assert json.loads((tmp_path / "state.json").read_text())["versions"] == OK


def test_quiet_scan_writes_nothing(tmp_path):
    run(tmp_path, OK)
    p = tmp_path / "state.json"
    before = (p.read_bytes(), p.stat().st_mtime_ns)
    run(tmp_path, OK, now=NOW + timedelta(hours=1))
    assert (p.read_bytes(), p.stat().st_mtime_ns) == before


def test_a_change_warns_until_acknowledged(tmp_path):
    run(tmp_path, OK)
    r = run(tmp_path, {**OK, "pillow": "13.1.0"}, now=NOW + timedelta(hours=1))
    assert r.status == "WARN" and "pillow 13.0.0 -> 13.1.0 (upgraded)" in r.message and "Acknowledge" in r.remediation
    again = run(tmp_path, {**OK, "pillow": "13.1.0"}, now=NOW + timedelta(hours=2))
    assert again.status == "WARN"                                                    # it stays until acknowledged
    cleared = cpp.acknowledge(cfg_for(tmp_path), _now=NOW + timedelta(hours=3))
    assert len(cleared) == 1 and "pillow" in cleared[0]
    done = run(tmp_path, {**OK, "pillow": "13.1.0"}, now=NOW + timedelta(hours=4))
    assert done.status == "PASS" and any("Acknowledged 2026-12-23 15:00" in d for d in done.details)
    assert cpp.acknowledge(cfg_for(tmp_path)) == []


def test_downgrade_and_removal_are_marked_for_a_closer_look(tmp_path):
    run(tmp_path, OK)
    r = run(tmp_path, {**OK, "pillow": "12.0.0", "pytest": ""}, now=NOW + timedelta(hours=1))
    assert r.status == "WARN" and r.message.count("look closer") == 2


def test_below_minimum_warns_with_the_upgrade_command_and_acknowledge_does_not_hide_it(tmp_path):
    first = run(tmp_path, {**OK, "pillow": "12.0.0"})
    assert first.status == "WARN" and "older than the 13.0.0 that requirements.txt asks for" in first.message
    assert 'python -m pip install --upgrade "pillow>=13.0.0"' in first.remediation
    assert cpp.acknowledge(cfg_for(tmp_path)) == []
    assert run(tmp_path, {**OK, "pillow": "12.0.0"}, now=NOW + timedelta(hours=1)).status == "WARN"
    fixed = run(tmp_path, OK, now=NOW + timedelta(hours=2))
    assert fixed.status == "WARN" and "pillow 12.0.0 -> 13.0.0 (upgraded)" in fixed.message and "older than" not in fixed.message
    assert len(cpp.acknowledge(cfg_for(tmp_path))) == 1 and run(tmp_path, OK, now=NOW + timedelta(hours=3)).status == "PASS"


def test_not_installed_optional_library_is_fine(tmp_path):
    r = run(tmp_path, {**OK, "pystray": ""})
    assert r.status == "PASS" and "3 watched" in r.message and any("pystray (not installed)" in d for d in r.details)


def test_extra_packages_are_watched(tmp_path):
    run(tmp_path, {**OK, "requests": "2.0"}, own={"extra_packages": ["Requests"]})
    r = run(tmp_path, {**OK, "requests": "2.1"}, own={"extra_packages": ["Requests"]}, now=NOW + timedelta(hours=1))
    assert r.status == "WARN" and "requests 2.0 -> 2.1" in r.message


def test_nothing_to_watch(tmp_path):
    r = run(tmp_path, {}, text="# nothing\n")
    assert r.status == "PASS" and "0 watched" in r.message and "requirements.txt lists no libraries" in r.details[0]


def test_severity_comes_from_the_config(tmp_path):
    assert run(tmp_path, OK, own={"severity": "HIGH"}).severity == "HIGH"
    c = {"checks": {"python_packages": {"state_file": str(tmp_path / "s2.json")}}}
    assert cpp.run(c, _now=NOW, _installed=OK, _requirements=REQS).severity == "MEDIUM"


def test_run_never_raises(tmp_path):
    r = cpp.run(cfg_for(tmp_path), _now=NOW, _installed=object(), _requirements=REQS)
    assert r.status == "ERROR" and r.message == "Could not check the Python libraries: AttributeError"      # the kind of error, never its text


def test_audit_off_by_default_never_calls_the_program(tmp_path):
    calls = []
    r = run(tmp_path, OK, _runner=fake_runner(1, json.dumps(AUDIT_DICT), calls=calls), _locate=lambda p: "X")
    assert r.status == "PASS" and calls == []
    assert all("Advisory audit" not in d for d in r.details)


def audit_cfg(tmp_path, **more):
    return {"audit": "auto", **more}


def test_audit_finding_fails_and_names_the_fix(tmp_path):
    calls = []
    r = run(tmp_path, OK, own=audit_cfg(tmp_path), _runner=fake_runner(1, json.dumps(AUDIT_DICT), calls=calls), _locate=lambda p: "X", _today=date(2026, 12, 23))
    assert r.status == "FAIL" and "pillow 13.0.0: PYSEC-1 (fixed in 13.1.0)" in r.message
    assert 'python -m pip install --upgrade "pillow"' in r.remediation and "pip-audit-ignore.txt" in r.remediation
    assert len(calls) == 1 and calls[0][1] == 120 and calls[0][0][0] == "X"
    assert any("Advisory audit finished 2026-12-23 12:00" in d for d in r.details)


def test_audit_runs_at_most_once_per_interval_but_the_result_stays(tmp_path):
    calls = []
    kw = dict(own=audit_cfg(tmp_path), _runner=fake_runner(1, json.dumps(AUDIT_DICT), calls=calls), _locate=lambda p: "X", _today=date(2026, 12, 23))
    run(tmp_path, OK, **kw)
    again = run(tmp_path, OK, now=NOW + timedelta(hours=5), **kw)
    assert again.status == "FAIL" and len(calls) == 1
    run(tmp_path, OK, now=NOW + timedelta(hours=25), **kw)
    assert len(calls) == 2


def test_audit_passes_the_unexpired_ignore_entries(tmp_path):
    (tmp_path / "ign.txt").write_text("PYSEC-2026-1 | 2027-01-31 | " + "z" * 50 + "\n", encoding="utf-8")
    calls = []
    run(tmp_path, OK, own=audit_cfg(tmp_path), _runner=fake_runner(0, "[]", calls=calls), _locate=lambda p: "X", _today=date(2026, 12, 23))
    assert calls[0][0][-2:] == ["--ignore-vuln", "PYSEC-2026-1"]
    (tmp_path / "state.json").unlink()
    calls.clear()
    run(tmp_path, OK, own=audit_cfg(tmp_path), _runner=fake_runner(0, "[]", calls=calls), _locate=lambda p: "X", _today=date(2027, 2, 1))
    assert "--ignore-vuln" not in calls[0][0]                                        # expired: no longer ignored


def test_audit_clean_is_pass(tmp_path):
    r = run(tmp_path, OK, own=audit_cfg(tmp_path), _runner=fake_runner(0, '{"dependencies": []}'), _locate=lambda p: "X")
    assert r.status == "PASS" and any("Advisory audit finished" in d for d in r.details)


def test_audit_program_missing_warns_and_says_how(tmp_path):
    r = run(tmp_path, OK, own=audit_cfg(tmp_path), _locate=lambda p: None)
    assert r.status == "WARN" and "pip-audit was not found" in r.message and "python -m pip install pip-audit" in r.message


def test_failed_audit_keeps_the_last_result_and_says_so(tmp_path):
    kw = dict(own=audit_cfg(tmp_path), _locate=lambda p: "X", _today=date(2026, 12, 23))
    run(tmp_path, OK, _runner=fake_runner(1, json.dumps(AUDIT_DICT)), **kw)
    r = run(tmp_path, OK, now=NOW + timedelta(hours=30), _runner=fake_runner(None), **kw)
    assert r.status == "FAIL" and any("FAILED" in d for d in r.details) and "pillow" in r.message          # the vulnerability does not vanish
    ok_again = run(tmp_path, OK, now=NOW + timedelta(hours=32), _runner=fake_runner(0, "[]"), **kw)
    assert ok_again.status == "PASS"


def test_failed_audit_without_earlier_result_warns(tmp_path):
    r = run(tmp_path, OK, own=audit_cfg(tmp_path), _runner=fake_runner(2, ""), _locate=lambda p: "X")
    assert r.status == "WARN" and "advisory audit could not run" in r.message and "exit code 2" in r.message


def test_unreadable_ignore_file_is_said(tmp_path):
    (tmp_path / "ign.txt").write_text("garbage\n", encoding="utf-8")
    r = run(tmp_path, OK, own=audit_cfg(tmp_path), _runner=fake_runner(0, "[]"), _locate=lambda p: "X", _today=date(2026, 12, 23))
    assert r.status == "WARN" and "ign.txt could not be read" in r.message


def test_old_audit_result_is_not_shown_after_the_audit_is_switched_off(tmp_path):
    kw = dict(_locate=lambda p: "X", _today=date(2026, 12, 23))
    run(tmp_path, OK, own=audit_cfg(tmp_path), _runner=fake_runner(1, json.dumps(AUDIT_DICT)), **kw)
    r = run(tmp_path, OK, now=NOW + timedelta(hours=1))
    assert r.status == "PASS" and all("Advisory audit" not in d for d in r.details)


def test_pending_changes_are_listed_beside_a_vulnerability(tmp_path):
    kw = dict(own=audit_cfg(tmp_path), _locate=lambda p: "X", _today=date(2026, 12, 23))
    run(tmp_path, OK, _runner=fake_runner(0, "[]"), **kw)
    r = run(tmp_path, {**OK, "pytest": "9.3.0"}, now=NOW + timedelta(hours=1), _runner=fake_runner(0, "[]"), **kw)
    assert r.status == "WARN"
    r = run(tmp_path, {**OK, "pytest": "9.4.0"}, now=NOW + timedelta(hours=30), _runner=fake_runner(1, json.dumps(AUDIT_DICT)), **kw)
    assert r.status == "FAIL" and any("pytest 9.2.0" in d or "pytest 9.3.0" in d for d in r.details)


def test_the_logger_gets_one_line_per_change(tmp_path, caplog):
    run(tmp_path, OK)
    with caplog.at_level("INFO", logger="EverydayAI-Shield"):
        run(tmp_path, {**OK, "pillow": "13.1.0"}, now=NOW + timedelta(hours=1))
        run(tmp_path, {**OK, "pillow": "13.1.0"}, now=NOW + timedelta(hours=2))
    lines = [r.message for r in caplog.records if "Python library change" in r.message]
    assert lines == ["Python library change: pillow 13.0.0 -> 13.1.0 (upgraded) at 2026-12-23 13:00"]


def _shipped_python_packages_entry():
    """The entry as committed (git HEAD), so a switch the user flipped in the Configure tab of a working copy does not count as the default.
    Falls back to the working file when git or a history is not there."""
    from process_utils import run_hidden
    try:
        out = run_hidden(["git", "show", "HEAD:config.json"], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", timeout=30)
        if out.returncode == 0:
            return json.loads(out.stdout)["checks"]["python_packages"]
    except Exception:
        pass
    return json.loads((ROOT / "config.json").read_text(encoding="utf-8"))["checks"]["python_packages"]


def test_it_is_registered_off_by_default():
    if not (ROOT / "config.json").exists():
        pytest.skip("config.json is not in the cloud copy (it is never staged there)")
    cfg = _shipped_python_packages_entry()
    assert cfg["enabled"] is False and cfg["severity"] == "MEDIUM" and cfg["description"]
    for key, value in cpp.DEFAULTS.items():
        if key in cfg:
            assert cfg[key] == value, key
    assert cfg["audit"] == "off" and cfg["pip_audit_path"] == "" and cfg["extra_packages"] == []


def test_the_working_config_has_the_entry_and_a_boolean_switch():
    if not (ROOT / "config.json").exists():
        pytest.skip("config.json is not in the cloud copy (it is never staged there)")
    cfg = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))["checks"]["python_packages"]
    assert isinstance(cfg["enabled"], bool) and cfg["severity"] == "MEDIUM" and cfg["description"]


def test_the_audit_setting_is_not_case_sensitive(tmp_path):
    calls = []
    r = run(tmp_path, OK, own={"audit": "Auto"}, _runner=fake_runner(0, "[]", calls=calls), _locate=lambda p: "X")
    assert r.status == "PASS" and len(calls) == 1
    calls.clear()
    run(tmp_path, OK, own={"audit": "off"}, _runner=fake_runner(0, "[]", calls=calls), _locate=lambda p: "X", now=NOW + timedelta(days=3))
    assert calls == []


def test_only_watched_libraries_are_kept_in_the_state(tmp_path):
    r = run(tmp_path, {**OK, "somethingelse": "1.0"})
    assert "somethingelse" not in json.loads((tmp_path / "state.json").read_text())["versions"]
    assert all("somethingelse" not in d for d in r.details)


def test_state_path_resolution():
    rel = cpp.state_path({"checks": {"python_packages": {"state_file": "history/x.json"}}})
    assert rel == cpp.ROOT / "history/x.json" and rel.is_absolute()
    absolute = Path("/data/state.json").resolve()
    assert cpp.state_path({"checks": {"python_packages": {"state_file": str(absolute)}}}) == absolute
    assert cpp.state_path({}) == cpp.ROOT / "history\\python_packages_state.json"
