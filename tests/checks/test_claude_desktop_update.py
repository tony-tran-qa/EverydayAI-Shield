"""Tests for the claude_desktop_update check: version tracking, success and failure warnings (both signals), acknowledge, state safety."""
import json
import sys
from datetime import datetime, timedelta

import pytest
from tests.support import ROOT

sys.path.insert(0, str(ROOT / "checks"))

import check_claude_desktop_update as chk  # noqa: E402

T0 = datetime(2026, 12, 17, 17, 0, 0)


def cfg(tmp_path):
    return {"checks": {chk.CHECK_ID: {"severity": "MEDIUM", "state_file": str(tmp_path / "state.json"),
                                     "log_path": str(tmp_path / "app.log"), "package_name": "Claude", "fail_after_minutes": 30}}}


def go(c, minutes, version, lines=0, targets=()):
    """One scan at T0 + minutes with the machine reads stubbed out."""
    return chk.run(c, _now=T0 + timedelta(minutes=minutes), _version=version, _lines=lines, _targets=list(targets))


def ev(minutes, event_id, version):
    return (T0 + timedelta(minutes=minutes), event_id, version)


def test_newest_version_picks_highest_numerically():
    keys = ["Claude_19.9.0.0_x64__abc", "Claude_19.39161.1.0_x64__abc", "ClaudeOther_99.0.0.0_x64__abc", "Other_1.0.0.0_x64__abc"]
    assert chk.newest_version(keys, "Claude") == "19.39161.1.0"
    assert chk.newest_version(["Other_1.0.0.0_x64__abc"], "Claude") == ""


def test_first_run_records_version_without_warning(tmp_path):
    assert go(cfg(tmp_path), 0, "1.0.0.0").status == "PASS"
    assert json.loads((tmp_path / "state.json").read_text())["seen_version"] == "1.0.0.0"


def test_first_run_judges_nothing_from_before_it(tmp_path):
    c = cfg(tmp_path)
    r = go(c, 0, "1.0.0.0", targets=[ev(-120, 855, "9.9.0.0")])
    assert r.status == "PASS"
    assert go(c, 60, "1.0.0.0").status == "PASS"


def test_update_success_warns_until_acknowledged(tmp_path):
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    r = go(c, 5, "1.1.0.0")
    assert r.status == "WARN" and "UPDATED" in r.message and "1.0.0.0 -> 1.1.0.0" in r.message
    assert go(c, 10, "1.1.0.0").status == "WARN"
    assert len(chk.acknowledge(c, _now=T0 + timedelta(minutes=11))) == 1
    r = go(c, 12, "1.1.0.0")
    assert r.status == "PASS" and any("acknowledged 2026-12-17 17:11" in d for d in r.details)


def test_log_signal_fails_after_the_wait_and_not_before(tmp_path):
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    assert go(c, 1, "1.0.0.0", lines=1).status == "PASS"
    assert go(c, 29, "1.0.0.0").status == "PASS"
    r = go(c, 32, "1.0.0.0")
    assert r.status == "WARN" and "DID NOT FINISH" in r.message and "quit to update" in r.message
    assert go(c, 60, "1.0.0.0").message.count("DID NOT FINISH") == 1


def test_deployment_signal_higher_version_not_installed_fails(tmp_path):
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    assert go(c, 5, "1.0.0.0", targets=[ev(4, 855, "1.1.0.0")]).status == "PASS"       # staged, still inside the wait
    assert go(c, 20, "1.0.0.0", targets=[ev(19, 658, "1.1.0.0")]).status == "PASS"
    r = go(c, 36, "1.0.0.0")
    assert r.status == "WARN" and "DID NOT FINISH" in r.message
    assert "tried to install 1.1.0.0" in r.message and "855, 658" in r.message and "still 1.0.0.0" in r.message
    assert go(c, 90, "1.0.0.0").message.count("DID NOT FINISH") == 1                    # not repeated


def test_events_for_the_old_or_same_version_are_not_failures(tmp_path):
    """Windows retries the old version after a good update (errors 401/404/427): these must not count."""
    c = cfg(tmp_path)
    go(c, 0, "1.1.0.0")
    r = go(c, 40, "1.1.0.0", targets=[ev(5, 401, "1.0.0.0"), ev(5, 404, "1.0.0.0"), ev(6, 603, "1.1.0.0"), ev(7, 855, "1.1.0.0")])
    assert r.status == "PASS"


def test_deployment_signal_that_lands_is_only_an_update(tmp_path):
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    go(c, 5, "1.0.0.0", targets=[ev(4, 855, "1.1.0.0")])
    r = go(c, 20, "1.1.0.0")
    assert "UPDATED" in r.message and "DID NOT FINISH" not in r.message
    assert go(c, 80, "1.1.0.0").message.count("DID NOT FINISH") == 0


def test_both_signals_give_one_warning_with_two_reasons(tmp_path):
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    go(c, 1, "1.0.0.0", lines=1, targets=[ev(1, 855, "1.1.0.0")])
    r = go(c, 35, "1.0.0.0")
    assert r.message.count("DID NOT FINISH") == 1
    assert "Windows tried to install 1.1.0.0" in r.message and "quit to update" in r.message


def test_later_target_after_flagging_is_judged_separately(tmp_path):
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    go(c, 1, "1.0.0.0", targets=[ev(1, 855, "1.1.0.0")])
    go(c, 35, "1.0.0.0")
    go(c, 36, "1.0.0.0", targets=[ev(36, 855, "1.2.0.0")])
    r = go(c, 70, "1.0.0.0")
    assert "1.1.0.0" in r.message and "1.2.0.0" in r.message and r.message.count("DID NOT FINISH") == 1


def test_late_success_after_failure_keeps_both_warnings(tmp_path):
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    go(c, 1, "1.0.0.0", lines=1)
    go(c, 40, "1.0.0.0")
    r = go(c, 50, "1.1.0.0")
    assert "DID NOT FINISH" in r.message and "UPDATED" in r.message
    assert len(chk.acknowledge(c, _now=T0 + timedelta(minutes=51))) == 2


def test_attempt_that_finishes_in_time_is_only_an_update(tmp_path):
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    go(c, 1, "1.0.0.0", lines=1)
    r = go(c, 10, "1.1.0.0")
    assert "UPDATED" in r.message and "DID NOT FINISH" not in r.message


def test_parse_events_takes_the_highest_version_and_ignores_other_apps():
    text = ("2026-12-17 13:40:56|855|updateList: Claude_19.28495.1.0_x64__pzs8sxrjxfjjc is updating to Claude_19.39161.0.0_x64__pzs8sxrjxfjjc\n"
            "2026-12-17 14:56:36|603|Started deployment ... Claude_19.28495.1.0_x64__pzs8sxrjxfjjc\n"
            "2026-12-17 14:57:00|855|ClaudeOther_99.0.0.0_x64__abc is updating\n"
            "garbage line\n"
            "2026-12-17 14:58:00|xx|Claude_1.0.0.0_x64__abc\n")
    got = chk.parse_events(text, "Claude")
    assert [(t.strftime("%H:%M"), i, v) for t, i, v in got] == [("13:40", 855, "19.39161.0.0"), ("14:56", 603, "19.28495.1.0")]


def test_failed_query_does_not_move_the_query_time(tmp_path, monkeypatch):
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    monkeypatch.setattr(chk, "deployment_targets", lambda *a: None)
    chk.run(c, _now=T0 + timedelta(minutes=3), _version="1.0.0.0", _lines=0)
    assert json.loads((tmp_path / "state.json").read_text())["appx_since"] == T0.strftime(chk.STAMP)
    seen = {}
    monkeypatch.setattr(chk, "deployment_targets", lambda name, since, now: seen.setdefault("since", since) and [])
    chk.run(c, _now=T0 + timedelta(minutes=6), _version="1.0.0.0", _lines=0)
    assert seen["since"] == T0.strftime(chk.STAMP)


def test_log_reader_reads_only_new_bytes_and_handles_rotation(tmp_path):
    log = tmp_path / "app.log"
    log.write_bytes(b"old line going down for update\n")
    state = chk.new_state()
    assert chk.read_attempt_lines(log, "going down for update", state) == 0
    with open(log, "ab") as fh:
        fh.write(b"noise\nGoing Down For Update now\n")
    assert chk.read_attempt_lines(log, "going down for update", state) == 1
    assert chk.read_attempt_lines(log, "going down for update", state) == 0
    log.write_bytes(b"going down for update\n")
    assert chk.read_attempt_lines(log, "going down for update", state) == 1
    assert chk.read_attempt_lines(tmp_path / "missing.log", "x", state) == 0


def test_corrupt_state_is_set_aside_not_overwritten_silently(tmp_path):
    p = tmp_path / "state.json"
    p.write_text("{not json", encoding="utf-8")
    assert chk.load_state(p)["seen_version"] == ""
    assert list(tmp_path.glob("state.json.bad-*"))


def test_old_state_file_without_the_new_fields_still_loads(tmp_path):
    p = tmp_path / "state.json"
    p.write_text(json.dumps({"seen_version": "1.0.0.0", "versions": [], "log_offset": 5, "attempt": None, "pending": [], "acknowledged": []}))
    c = cfg(tmp_path)
    assert go(c, 1, "1.0.0.0", targets=[ev(1, 855, "1.1.0.0")]).status == "PASS"


def test_quiet_scan_does_not_rewrite_the_state_file(tmp_path):
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    p = tmp_path / "state.json"
    before = p.stat().st_mtime_ns
    go(c, 3, "1.0.0.0")
    assert p.stat().st_mtime_ns == before


def test_package_not_installed_is_a_pass(tmp_path):
    r = go(cfg(tmp_path), 0, "")
    assert r.status == "PASS" and "not installed" in r.message


@pytest.mark.real_windows
@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_real_registry_and_deployment_log_reads_do_not_raise():
    assert isinstance(chk.installed_version("Claude"), str)
    got = chk.deployment_targets("Claude", (datetime.now() - timedelta(hours=1)).strftime(chk.STAMP), datetime.now())
    assert got is None or isinstance(got, list)


def test_install_attempts_are_counted_per_target_in_clusters_and_only_two_versions_are_kept(tmp_path):
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    go(c, 5, "1.0.0.0", targets=[ev(5, 855, "2.0.0.0"), ev(5, 658, "2.0.0.0"), ev(5, 638, "2.0.0.0")])      # one attempt, three events
    go(c, 60, "1.0.0.0", targets=[ev(50, 855, "2.0.0.0"), ev(51, 638, "2.0.0.0")])                           # second attempt, after the flag
    res = go(c, 120, "1.0.0.0", targets=[ev(110, 855, "2.0.0.0")])                                          # third
    t = json.loads((tmp_path / "state.json").read_text())["tries"]["2.0.0.0"]
    assert t["count"] == 3 and t["first"].endswith("17:05:00") and t["last"].endswith("18:50:00")
    assert any("2.0.0.0 x3" in d and "not installed yet" in d for d in res.details)
    go(c, 130, "1.0.0.0", targets=[ev(125, 855, "3.0.0.0")])
    go(c, 140, "1.0.0.0", targets=[ev(135, 855, "4.0.0.0")])
    assert list(json.loads((tmp_path / "state.json").read_text())["tries"]) == ["3.0.0.0", "4.0.0.0"]      # only the newest two


def test_attempts_of_the_old_or_installed_version_are_not_counted(tmp_path):
    c = cfg(tmp_path)
    go(c, 0, "2.0.0.0")
    go(c, 5, "2.0.0.0", targets=[ev(5, 855, "2.0.0.0"), ev(5, 855, "1.0.0.0")])
    assert json.loads((tmp_path / "state.json").read_text())["tries"] == {}


def test_a_quiet_scan_with_attempts_recorded_does_not_rewrite_the_state_file(tmp_path):
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    go(c, 5, "1.0.0.0", targets=[ev(5, 855, "2.0.0.0")])
    before = (tmp_path / "state.json").stat().st_mtime_ns
    go(c, 10, "1.0.0.0")
    assert (tmp_path / "state.json").stat().st_mtime_ns == before


def test_what_is_written_to_the_log(tmp_path):
    state = chk.new_state()
    say = lambda minutes, version, lines=0, targets=(): chk.evaluate(state, version, lines, T0 + timedelta(minutes=minutes), 30, list(targets))
    assert say(0, "1.0.0.0") == ["first run: recorded installed version 1.0.0.0 (no warning)"]
    assert say(1, "1.0.0.0", 1) == ["update attempt seen (app quit to update) while version is 1.0.0.0"]
    assert say(2, "1.0.0.0", 0, [ev(2, 855, "2.0.0.0"), ev(2, 855, "2.0.0.0"), ev(3, 658, "2.0.0.0")]) == [f"deployment log: event {n} at 17:0{m}:00 for version 2.0.0.0, installed is 1.0.0.0" for n, m in ((855, 2), (658, 3))]
    assert say(31, "1.0.0.0") == ["update attempt of 2026-12-17 17:01:00 did not finish in 30 min: warning added (failed)"]
    assert say(32, "1.0.0.0") == ["install of 2.0.0.0 (first seen 2026-12-17 17:02:00) not complete after 30 min: warning added (failed)"]
    assert say(33, "2.0.0.0") == ["version changed 1.0.0.0 -> 2.0.0.0: warning added (updated)"] and say(34, "2.0.0.0") == []


def test_a_failure_after_an_update_is_a_warning_of_its_own(tmp_path):
    """The two waiting items are about different versions, so the second failure must not be added to the first."""
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    go(c, 1, "1.0.0.0", 1)
    go(c, 40, "1.0.0.0")
    go(c, 50, "2.0.0.0")
    go(c, 51, "2.0.0.0", 1)
    go(c, 90, "2.0.0.0")
    pending = json.loads((tmp_path / "state.json").read_text())["pending"]
    assert [(e["kind"], e.get("version") or e["new"]) for e in pending] == [("failed", "1.0.0.0"), ("updated", "2.0.0.0"), ("failed", "2.0.0.0")]


@pytest.mark.parametrize("pause, attempts", [(9, 1), (10, 2)])
def test_a_pause_of_ten_minutes_starts_a_new_attempt(pause, attempts):
    state = {"tries": {}}
    for minutes in (0, pause):
        chk._count_attempt(state, "2.0", T0 + timedelta(minutes=minutes))
    assert state["tries"]["2.0"]["count"] == attempts and state["tries"]["2.0"]["last"] == (T0 + timedelta(minutes=pause)).strftime(chk.STAMP)


def test_attempts_are_counted_since_the_first_one(tmp_path):
    c = cfg(tmp_path)
    go(c, 0, "1.0.0.0")
    go(c, 5, "1.0.0.0", targets=[ev(5, 855, "2.0.0.0")])
    go(c, 60, "1.0.0.0", targets=[ev(60, 855, "2.0.0.0")])
    assert json.loads((tmp_path / "state.json").read_text())["tries_since"] == "2026-12-17 17:05:00"
    assert any("2.0.0.0 x2" in d and d.endswith(", installed)") for d in go(c, 70, "2.0.0.0").details)


def test_which_part_of_a_long_log_is_read(tmp_path):
    log = tmp_path / "app.log"
    log.write_text("quitAndInstall\n" + "x" * 2 * chk.READ_LIMIT + "\nquitAndInstall\n")
    state = {"log_offset": 0}
    assert chk.read_attempt_lines(log, "QUITandinstall", state) == 1 and state["log_offset"] == log.stat().st_size


def test_which_events_are_asked_from_windows(monkeypatch):
    asked = []
    monkeypatch.setattr("process_utils.run_program", lambda args, **k: asked.append(args[-1]) or __import__("subprocess").CompletedProcess(args, 0, "2026-12-17 17:00:00|855|install Claude_2.0.0.0_x64|more", ""))
    assert chk.deployment_targets("Claude", "", T0) == [(T0, 855, "2.0.0.0")]
    assert "Id=855,658,638,603,401,404,678;" in asked[0] and "StartTime=[datetime]'2026-12-17 16:50:00'" in asked[0]
