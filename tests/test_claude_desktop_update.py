"""Tests for the claude_desktop_update check: version tracking, success and failure warnings, acknowledge, state-file safety."""
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "checks"))

import check_claude_desktop_update as chk  # noqa: E402

T0 = datetime(2026, 12, 17, 17, 0, 0)


def cfg(tmp_path):
    return {"checks": {chk.CHECK_ID: {"severity": "MEDIUM", "state_file": str(tmp_path / "state.json"),
                                     "log_path": str(tmp_path / "app.log"), "package_name": "Claude", "fail_after_minutes": 30}}}


def test_newest_version_picks_highest_numerically():
    keys = ["Claude_19.9.0.0_x64__abc", "Claude_19.39161.1.0_x64__abc", "ClaudeOther_99.0.0.0_x64__abc", "Other_1.0.0.0_x64__abc"]
    assert chk.newest_version(keys, "Claude") == "19.39161.1.0"
    assert chk.newest_version(["Other_1.0.0.0_x64__abc"], "Claude") == ""


def test_first_run_records_version_without_warning(tmp_path):
    r = chk.run(cfg(tmp_path), _now=T0, _version="1.0.0.0", _lines=0)
    assert r.status == "PASS"
    assert json.loads((tmp_path / "state.json").read_text())["seen_version"] == "1.0.0.0"


def test_update_success_warns_until_acknowledged(tmp_path):
    c = cfg(tmp_path)
    chk.run(c, _now=T0, _version="1.0.0.0", _lines=0)
    r = chk.run(c, _now=T0 + timedelta(minutes=5), _version="1.1.0.0", _lines=0)
    assert r.status == "WARN" and "UPDATED" in r.message and "1.0.0.0 -> 1.1.0.0" in r.message
    assert chk.run(c, _now=T0 + timedelta(minutes=10), _version="1.1.0.0", _lines=0).status == "WARN"   # stays
    cleared = chk.acknowledge(c, _now=T0 + timedelta(minutes=11))
    assert len(cleared) == 1
    r = chk.run(c, _now=T0 + timedelta(minutes=12), _version="1.1.0.0", _lines=0)
    assert r.status == "PASS" and any("acknowledged 2026-12-17 17:11" in d for d in r.details)


def test_failed_attempt_warns_after_the_wait_and_not_before(tmp_path):
    c = cfg(tmp_path)
    chk.run(c, _now=T0, _version="1.0.0.0", _lines=0)
    assert chk.run(c, _now=T0 + timedelta(minutes=1), _version="1.0.0.0", _lines=1).status == "PASS"    # attempt seen, still waiting
    assert chk.run(c, _now=T0 + timedelta(minutes=29), _version="1.0.0.0", _lines=0).status == "PASS"
    r = chk.run(c, _now=T0 + timedelta(minutes=32), _version="1.0.0.0", _lines=0)
    assert r.status == "WARN" and "DID NOT FINISH" in r.message and "still 1.0.0.0" in r.message
    assert chk.run(c, _now=T0 + timedelta(minutes=60), _version="1.0.0.0", _lines=0).message.count("DID NOT FINISH") == 1   # not repeated


def test_attempt_that_finishes_in_time_is_only_an_update(tmp_path):
    c = cfg(tmp_path)
    chk.run(c, _now=T0, _version="1.0.0.0", _lines=0)
    chk.run(c, _now=T0 + timedelta(minutes=1), _version="1.0.0.0", _lines=1)
    r = chk.run(c, _now=T0 + timedelta(minutes=10), _version="1.1.0.0", _lines=0)
    assert "UPDATED" in r.message and "DID NOT FINISH" not in r.message


def test_late_success_after_failure_keeps_both_warnings(tmp_path):
    c = cfg(tmp_path)
    chk.run(c, _now=T0, _version="1.0.0.0", _lines=0)
    chk.run(c, _now=T0 + timedelta(minutes=1), _version="1.0.0.0", _lines=1)
    chk.run(c, _now=T0 + timedelta(minutes=40), _version="1.0.0.0", _lines=0)
    r = chk.run(c, _now=T0 + timedelta(minutes=50), _version="1.1.0.0", _lines=0)
    assert "DID NOT FINISH" in r.message and "UPDATED" in r.message
    assert len(chk.acknowledge(c, _now=T0 + timedelta(minutes=51))) == 2


def test_log_reader_reads_only_new_bytes_and_handles_rotation(tmp_path):
    log = tmp_path / "app.log"
    log.write_bytes(b"old line going down for update\n")
    state = chk.new_state()
    assert chk.read_attempt_lines(log, "going down for update", state) == 0        # first call: note the end only
    with open(log, "ab") as fh:
        fh.write(b"noise\nGoing Down For Update now\n")
    assert chk.read_attempt_lines(log, "going down for update", state) == 1
    assert chk.read_attempt_lines(log, "going down for update", state) == 0
    log.write_bytes(b"going down for update\n")                                    # replaced, shorter
    assert chk.read_attempt_lines(log, "going down for update", state) == 1
    assert chk.read_attempt_lines(tmp_path / "missing.log", "x", state) == 0


def test_corrupt_state_is_set_aside_not_overwritten_silently(tmp_path):
    p = tmp_path / "state.json"
    p.write_text("{not json", encoding="utf-8")
    state = chk.load_state(p)
    assert state["seen_version"] == ""
    assert list(tmp_path.glob("state.json.bad-*"))


def test_unchanged_scan_does_not_rewrite_the_state_file(tmp_path):
    c = cfg(tmp_path)
    chk.run(c, _now=T0, _version="1.0.0.0", _lines=0)
    p = tmp_path / "state.json"
    before = p.stat().st_mtime_ns
    chk.run(c, _now=T0 + timedelta(minutes=3), _version="1.0.0.0", _lines=0)
    assert p.stat().st_mtime_ns == before


def test_package_not_installed_is_a_pass(tmp_path):
    r = chk.run(cfg(tmp_path), _now=T0, _version="", _lines=0)
    assert r.status == "PASS" and "not installed" in r.message


@pytest.mark.skipif(sys.platform != "win32", reason="registry")
def test_real_registry_read_does_not_raise():
    assert isinstance(chk.installed_version("Claude"), str)
