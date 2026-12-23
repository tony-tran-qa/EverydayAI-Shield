"""One check inside a time limit (check_runner.py), and how the engine uses it."""
import logging
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import engine                                               # noqa: E402
import check_runner as cr                                   # noqa: E402
import check_trust                                          # noqa: E402
from engine import CheckRegistry, CheckResult, ScanEngine    # noqa: E402


def test_the_limit_comes_from_the_setting_then_the_check_then_the_default_and_bad_values_are_ignored():
    own = SimpleNamespace(TIME_LIMIT_SECONDS=900)
    assert cr.limit_for({"time_limit_seconds": 30}, own) == 30.0
    assert cr.limit_for({}, own) == 900.0 and cr.limit_for(None, None) == cr.DEFAULT_LIMIT == 180.0
    for bad in ("60", None, True, 0, -5):
        assert cr.limit_for({"time_limit_seconds": bad}, own) == 900.0
    assert cr.limit_for({"time_limit_seconds": 1}) == cr.MIN_LIMIT == 5.0


def test_a_finished_a_crashed_and_an_exiting_check():
    r = cr.CheckRunner()
    out = r.run("a", lambda: 7, 5)
    assert (out.state, out.value) == ("done", 7) and out.seconds >= 0
    assert (lambda o: (o.state, o.error))(r.run("a", lambda: 1 / 0, 5)) == ("crashed", "division by zero")
    assert r.run("a", lambda: sys.exit("bye"), 5).state == "crashed"


def test_a_late_check_is_left_behind_not_started_twice_and_runs_again_once_it_has_ended():
    r, gate, calls = cr.CheckRunner(wait_slice=0.01), threading.Event(), []

    def slow():
        calls.append(1)
        gate.wait(5)
        return "late"
    assert r.run("slow", slow, 0.03).state == "timeout"
    assert r.run("slow", slow, 0.03).state == "busy" and len(calls) == 1
    assert r.run("other", lambda: "ok", 1).value == "ok"
    gate.set()
    r._late["slow"].join(5)
    assert r.run("slow", slow, 1).value == "late" and len(calls) == 2 and r._late == {}


def test_time_asleep_does_not_count_against_the_limit():
    clock = iter([0.0, 30000.0])                    # the laptop slept for hours while the check was running
    gate = threading.Event()
    threading.Timer(0.05, gate.set).start()
    out = cr.CheckRunner(wait_slice=0.02, clock=lambda: next(clock)).run("a", lambda: gate.wait(5), 60)
    assert out.state == "done" and out.seconds == 30000.0


def test_slowest_names_the_three_longest_and_nothing_quick():
    rs = [SimpleNamespace(check_id=n, seconds=s) for n, s in (("a", 0.05), ("b", 2), ("c", 11.26), ("d", 1), ("e", 0.5))]
    assert cr.slowest(rs) == "c 11.3s, b 2.0s, d 1.0s" and cr.slowest([SimpleNamespace(check_id="x")]) == ""


# ---- through the engine

def registry(tmp_path, config=None, **checks):
    folder = tmp_path / "checks"
    folder.mkdir()
    for name, body in checks.items():
        (folder / f"check_{name}.py").write_text("from engine import CheckResult\n" + body, encoding="utf-8")
    check_trust.write(folder)
    return CheckRegistry(folder, config or {"checks": {}}, logging.getLogger("test-runner"))


OK = "def run(config):\n    return CheckResult('{0}', 'FAIL', 'HIGH', 'bad', details=['[!] one', 'note'])\n"


def test_one_hanging_check_becomes_an_error_and_the_rest_still_report(tmp_path, monkeypatch):
    hang = "import threading\nGATE = threading.Event()\ndef run(config):\n    GATE.wait(5)\n    return CheckResult('a_hang', 'PASS', 'LOW', 'ok')\n"
    reg = registry(tmp_path, {"checks": {"a_hang": {"severity": "HIGH"}}}, a_hang=hang, b_ok=OK.format("b_ok"))
    reg._runner = cr.CheckRunner(wait_slice=0.01)
    asked = []
    monkeypatch.setattr(engine, "limit_for", lambda cfg, module: asked.append((cfg, module.__name__)) or 0.2)
    first, second = reg.run_all()
    assert (first.status, first.severity) == ("ERROR", "HIGH") and "did not finish within 0 seconds" in first.message
    assert asked[0] == ({"severity": "HIGH"}, "check_a_hang")
    assert second.status == "FAIL"
    assert "still running" in reg.run_one("a_hang").message
    reg._checks["a_hang"].GATE.set()
    reg._runner._late["a_hang"].join(5)
    assert reg.run_one("a_hang").status == "PASS"


def test_a_result_is_passed_through_unchanged_with_its_time_and_its_findings_added(tmp_path):
    reg = registry(tmp_path, b_ok=OK.format("b_ok"))
    direct = reg._checks["b_ok"].run({})
    [r] = reg.run_all()
    same = ("check_id", "status", "severity", "message", "details", "remediation")
    assert all(getattr(r, k) == getattr(direct, k) for k in same)
    assert [f.text for f in r.findings] == ["[!] one"] and r.seconds > 0


def test_a_check_that_returns_nothing_is_an_error_and_an_unknown_check_is_none(tmp_path):
    reg = registry(tmp_path, empty="def run(config):\n    return None\n")
    assert reg.run_all()[0].message == "Check crashed: it did not return a result" and reg.run_one("nope") is None


def test_the_scan_line_names_the_slowest_checks(caplog):
    results = [CheckResult("a", "PASS", "LOW", "ok", seconds=3.0)]
    with caplog.at_level("INFO", logger="t-scan"):
        ScanEngine(SimpleNamespace(run_all=lambda: results), {}, logging.getLogger("t-scan"))._scan()
        results[0].seconds = 0.0
        ScanEngine(SimpleNamespace(run_all=lambda: results), {}, logging.getLogger("t-scan"))._scan()
    lines = [r.getMessage() for r in caplog.records if "Scan complete" in r.getMessage()]
    assert lines[0].endswith("| slowest: a 3.0s") and "slowest" not in lines[1]
