"""Tests for checks/check_download_guard.py - the adapter between Shield's config and the download_guard package.
Nothing here needs Windows: the web mark, PowerShell and the clock are replaced by fakes, and the folders are temp folders."""

import types
import importlib.util
import json
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

_spec = importlib.util.spec_from_file_location("check_download_guard", ROOT / "checks" / "check_download_guard.py")
cdg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cdg)

import download_guard as dg                                    # noqa: E402

NOW = datetime(2026, 12, 22, 12, 0, 0)


@pytest.fixture(autouse=True)
def fresh_state(monkeypatch):
    cdg._state.update(fingerprint=None, pipeline=None, store=None, policy=None, problems=[], checked=0, folders=[])
    monkeypatch.setattr(cdg, "IS_WINDOWS", True)
    monkeypatch.setattr(cdg, "_now", lambda: NOW)
    yield


def rec(severity, name="a.exe", hours_ago=1.0, host="example.org", titles=("Program downloaded from the web",)):
    return {"ts": (NOW - timedelta(hours=hours_ago)).isoformat(timespec="seconds"), "severity": severity, "path": f"C:\\Users\\x\\Downloads\\{name}",
            "host": host, "findings": [{"rule": "T01", "severity": severity, "title": t, "detail": ""} for t in titles]}


# ---- the verdict -----------------------------------------------------------------------------------------------------------

def test_status_follows_the_most_serious_record():
    assert cdg.evaluate([], [], [])[0] == "PASS"
    assert cdg.evaluate([rec("LOW")], [], [])[0] == "PASS"
    assert cdg.evaluate([rec("MEDIUM")], [], [])[0] == "WARN"
    assert cdg.evaluate([rec("MEDIUM"), rec("HIGH")], [], [])[0] == "FAIL"
    assert cdg.evaluate([], ["policy file unreadable"], [])[0] == "WARN"
    assert cdg.evaluate([], [], ["C:\\nope"])[0] == "WARN"


def test_problem_lines_start_with_markers_the_history_understands_and_low_notes_do_not():
    _s, message, details = cdg.evaluate([rec("HIGH", "x.exe"), rec("MEDIUM", "y.exe"), rec("LOW", "z.exe")], ["hash list: line 2 bad"], ["C:\\gone"])
    assert message == "1 download(s) look dangerous"
    assert details[0].startswith("[!] x.exe:") and details[1].startswith("[~] y.exe:")
    assert any(d.startswith("[~] hash list") for d in details) and any(d.startswith("[~] folder not found: C:\\gone") for d in details)
    assert any(d.startswith("note: z.exe") for d in details) and not any(d.startswith(("[!]", "[~]")) and "z.exe" in d for d in details)


def test_describe_names_the_file_the_findings_the_site_and_the_path():
    text = cdg.describe(rec("HIGH", "inv.pdf.exe", host="203.0.113.5", titles=("A", "B")))
    assert text.startswith("inv.pdf.exe: A, B from 203.0.113.5 - C:\\Users\\x\\Downloads\\inv.pdf.exe")
    assert " from example" not in cdg.describe(rec("HIGH", host="", titles=("X",))) and cdg.describe(rec("HIGH", host="", titles=("X",))).startswith("a.exe: X - ")


def test_only_recent_flagged_records_count():
    class S:
        def recent(self, n):
            return [rec("HIGH", "old.exe", hours_ago=100), rec("INFO", "info.exe"), rec("MEDIUM", "new.exe", hours_ago=2)]
    got = cdg.active_records(S(), 48, NOW)
    assert [dg.model.file_name(r["path"]) for r in got] == ["new.exe"]
    assert cdg.active_records(S(), 200, NOW)[0]["path"].endswith("old.exe")


# ---- building from settings ------------------------------------------------------------------------------------------------

def cfg(**over):
    return {**cdg.DEFAULTS, **over}


def test_build_uses_settings_for_folders_store_and_signature_checking(tmp_path):
    verifier = lambda paths: {}                                   # noqa: E731
    pipeline, store, policy, problems, folders = cdg.build(cfg(folders=[str(tmp_path / "dl")], store_path="out/dg.jsonl", store_max_mb=1, store_backups=2),
                                                           verifier=verifier, base=tmp_path)
    assert folders == [str(tmp_path / "dl")] and problems == [] and store.path == tmp_path / "out" / "dg.jsonl"
    assert store.max_bytes == 1 << 20 and store.backups == 2
    assert [type(e).__name__ for e in pipeline.enrichers] == ["MotwReader", "TypeSniffer", "HashEnricher", "SignatureEnricher"]
    assert [type(d).__name__ for d in pipeline.detectors] == ["TypeTriage", "LocalHashList", "EShieldOnDemand"]
    off = cdg.build(cfg(on_demand_scan="off"), verifier=verifier, base=tmp_path)[0]
    assert [type(d).__name__ for d in off.detectors] == ["TypeTriage", "LocalHashList"]
    always = cdg.build(cfg(on_demand_scan="always", on_demand_max_scans=2, on_demand_timeout_seconds=9, on_demand_total_seconds=30, on_demand_max_file_mb=1),
                       verifier=verifier, base=tmp_path)[0].detectors[2]
    assert (always.mode, always.max_scans, always.timeout, always.total, always.max_bytes) == ("always", 2, 9.0, 30.0, 1 << 20)
    p2 = cdg.build(cfg(check_signatures=False), base=tmp_path)[0]
    assert "SignatureEnricher" not in [type(e).__name__ for e in p2.enrichers]


def test_build_defaults_to_the_downloads_folder_of_the_environment(tmp_path):
    folders = cdg.build(cfg(check_signatures=False), env={"USERPROFILE": str(tmp_path)}, base=tmp_path)[4]
    assert folders == [str(tmp_path / "Downloads")]


def test_build_reports_policy_and_hash_list_problems_instead_of_failing(tmp_path):
    (tmp_path / "bad.txt").write_text("zzz\n" + "a" * 64 + " Evil\n", encoding="utf-8")
    pipeline, _s, _p, problems, _f = cdg.build(cfg(check_signatures=False, bad_hashes_file="bad.txt", allow_hashes_file="missing.txt",
                                                   policy={"rules": {"T99": {"enabled": False}}}), base=tmp_path)
    text = " | ".join(problems)
    assert "bad_hashes_file: line 1" in text and "allow_hashes_file: hash list unreadable" in text and "T99" in text
    assert pipeline.detectors[1].bad == {"a" * 64: "Evil"}


def test_relative_paths_resolve_against_the_program_folder_and_variables_expand(monkeypatch, tmp_path):
    assert cdg.resolve("logs/x.jsonl", tmp_path) == tmp_path / "logs" / "x.jsonl"
    monkeypatch.setenv("DG_TEST_DIR", str(tmp_path))
    assert cdg.resolve("%DG_TEST_DIR%/a" if os.name == "nt" else "$DG_TEST_DIR/a", Path("/elsewhere")) == tmp_path / "a"


def test_the_pipeline_is_kept_between_scans_and_rebuilt_when_a_setting_changes(monkeypatch):
    built = []
    monkeypatch.setattr(cdg, "build", lambda c, **k: built.append(c) or (object(), object(), object(), ["p"], ["f"]))
    a = cdg.pipeline_for(cfg())
    b = cdg.pipeline_for(cfg())
    assert a == b and len(built) == 1
    cdg.pipeline_for(cfg(max_files=5))
    assert len(built) == 2 and cdg._state["problems"] == ["p"] and cdg._state["checked"] == 0


# ---- run -------------------------------------------------------------------------------------------------------------------

def test_not_windows_is_a_skip_and_a_crash_is_an_error_with_the_type_only(monkeypatch):
    monkeypatch.setattr(cdg, "IS_WINDOWS", False)
    assert cdg.run({}).status == "SKIP"
    monkeypatch.setattr(cdg, "IS_WINDOWS", True)
    monkeypatch.setattr(cdg, "pipeline_for", lambda c: (_ for _ in ()).throw(PermissionError("C:\\secret path")))
    r = cdg.run({"checks": {"download_guard": {"severity": "MEDIUM"}}})
    assert r.status == "ERROR" and r.severity == "MEDIUM" and "PermissionError" in r.message and "secret" not in r.message


def test_end_to_end_on_a_temp_folder_through_run(tmp_path):
    folder = tmp_path / "Downloads"
    folder.mkdir()
    old = (NOW - timedelta(minutes=5)).timestamp()
    (folder / "invoice.pdf.exe").write_bytes(b"MZ" + b"\0" * 40)
    (folder / "notes.txt").write_text("hello")
    for f in folder.iterdir():
        os.utime(f, (old, old))
    cdg._now = datetime.now                                       # the real clock: files were just given real times
    for f in folder.iterdir():
        os.utime(f, (datetime.now().timestamp() - 300,) * 2)
    config = {"checks": {"download_guard": {"folders": [str(folder)], "store_path": str(tmp_path / "dg.jsonl"), "check_signatures": False, "settle_seconds": 1}}}
    r = cdg.run(config)
    assert r.status == "FAIL" and r.check_id == "download_guard" and r.severity == "HIGH"
    assert any(d.startswith("[!] invoice.pdf.exe:") for d in r.details) and r.remediation
    assert "2 file(s) checked since start" in r.details[-1]
    again = cdg.run(config)
    assert again.status == "FAIL" and "2 file(s) checked since start" in again.details[-1]        # nothing new, the finding stays visible for alert_hours
    assert (tmp_path / "dg.jsonl").read_text(encoding="utf-8").count("\n") == 1                    # and was stored once


def test_a_clean_folder_passes_and_says_how_many_files_it_looked_at(tmp_path):
    folder = tmp_path / "d"
    folder.mkdir()
    (folder / "readme.txt").write_text("hi")
    os.utime(folder / "readme.txt", (datetime.now().timestamp() - 300,) * 2)
    cdg._now = datetime.now
    r = cdg.run({"checks": {"download_guard": {"folders": [str(folder)], "store_path": str(tmp_path / "s.jsonl"), "check_signatures": False}}})
    assert r.status == "PASS" and r.message == "Downloads look normal (1 file(s) checked since start)" and r.remediation == ""


def test_a_missing_watched_folder_is_a_warning_not_a_crash(tmp_path):
    r = cdg.run({"checks": {"download_guard": {"folders": [str(tmp_path / "nope")], "store_path": str(tmp_path / "s.jsonl"), "check_signatures": False}}})
    assert r.status == "WARN" and any(d.startswith("[~] folder not found") for d in r.details)


def test_build_adds_clamav_and_yara_only_when_switched_on_and_reports_a_missing_program(tmp_path):
    base = cdg.build(cfg(check_signatures=False), base=tmp_path)
    assert [type(d).__name__ for d in base[0].detectors] == ["TypeTriage", "LocalHashList", "EShieldOnDemand"] and base[3] == []       # both off by default
    clam_exe = tmp_path / "clamscan.exe"
    clam_exe.write_text("x")
    rules = tmp_path / "rules.yar"
    rules.write_text("rule R { condition: false }")
    yara_exe = tmp_path / "yara64.exe"
    yara_exe.write_text("x")
    (tmp_path / "allow.txt").write_text("b" * 64 + " my own tool\n", encoding="utf-8")
    on = cdg.build(cfg(check_signatures=False, on_demand_scan="off", allow_hashes_file="allow.txt", clamav_scan="auto", clamav_path=str(clam_exe), clamav_database="db", clamav_max_db_age_days=3,
                       clamav_max_scans=1, clamav_timeout_seconds=7, clamav_total_seconds=9, clamav_max_file_mb=2,
                       yara_scan="auto", yara_path=str(yara_exe), yara_rules_file="rules.yar", yara_max_scans=4, yara_timeout_seconds=5,
                       yara_total_seconds=8, yara_max_file_mb=3), base=tmp_path)
    c, y = on[0].detectors[2], on[0].detectors[3]
    assert on[3] == [] and (type(c).__name__, type(y).__name__) == ("ClamAvEngine", "YaraEngine")
    assert (c.mode, c.max_scans, c.timeout, c.total, c.max_bytes, c.max_db_age_days, c.database) == ("auto", 1, 7.0, 9.0, 2 << 20, 3, str(tmp_path / "db"))
    assert (y.mode, y.max_scans, y.timeout, y.total, y.max_bytes, y.rules_file) == ("auto", 4, 5.0, 8.0, 3 << 20, str(rules))
    assert c._locate() == str(clam_exe) and y._locate() == str(yara_exe)
    assert c.allow == {"b" * 64: "my own tool"} and y.allow == {"b" * 64: "my own tool"}          # a file on the allow list is not scanned by any engine
    missing = cdg.build(cfg(check_signatures=False, on_demand_scan="off", clamav_scan="auto", clamav_path=str(tmp_path / "no.exe"),
                            yara_scan="auto", yara_path="", yara_rules_file=""), base=tmp_path)[3]
    text = " | ".join(missing)
    assert "clamscan.exe was not found" in text and "YARA program was not found" in text and "rules file was not found" in text
    no_rules = cdg.build(cfg(check_signatures=False, on_demand_scan="off", yara_scan="auto", yara_path=str(yara_exe), yara_rules_file="gone.yar"), base=tmp_path)[3]
    assert " | ".join(no_rules) == "yara_scan is on but the rules file was not found (set yara_rules_file)"


def test_the_shipped_defaults_keep_the_new_engines_off_and_a_problem_makes_the_card_warn():
    assert cdg.DEFAULTS["clamav_scan"] == "off" and cdg.DEFAULTS["yara_scan"] == "off"
    status = cdg.evaluate([], ["clamav_scan is on but clamscan.exe was not found (set clamav_path to its full path)"], [])[0]
    assert status == "WARN"


# ---- Phase 3 (Sysmon source) and Phase 5 (quarantine) settings ---------------------------------------------------------------

def test_the_shipped_defaults_keep_sysmon_and_quarantine_off_with_safe_limits():
    d = cdg.DEFAULTS
    assert d["sysmon_source"] == "off" and d["quarantine"] == "off"
    assert (d["sysmon_max_events"], d["sysmon_lookback_minutes"], d["sysmon_timeout_seconds"]) == (200, 60, 20)
    assert (d["quarantine_dir"], d["quarantine_min_severity"], d["quarantine_max_per_hour"]) == ("logs/quarantine", "HIGH", 20)
    pipeline = cdg.build(cfg(check_signatures=False), base=Path("/x"))[0]
    assert type(pipeline.source).__name__ == "FolderSource" and type(pipeline.responder).__name__ == "AlertOnly"


def test_build_adds_the_sysmon_source_and_the_quarantine_only_when_switched_on(tmp_path):
    folder = tmp_path / "dl"
    on = cdg.build(cfg(check_signatures=False, folders=[str(folder)], sysmon_source="auto", sysmon_max_events=7, sysmon_lookback_minutes=5,
                       sysmon_timeout_seconds=3, settle_seconds=4, max_age_days=2, quarantine="on", quarantine_dir="qq",
                       quarantine_min_severity="MEDIUM", quarantine_max_per_hour=3), base=tmp_path)
    pipeline, problems = on[0], on[3]
    folder_source, sysmon = pipeline.source.sources
    assert type(pipeline.source).__name__ == "CompositeSource" and type(folder_source).__name__ == "FolderSource" and problems == []
    assert (sysmon.folders, sysmon.max_events, sysmon.lookback, sysmon.timeout, sysmon.settle, sysmon.max_age) == ([str(folder)], 7, 5.0, 3.0, 4.0, 2 * 86400.0)
    q = pipeline.responder
    assert type(q).__name__ == "Quarantine" and q.folder == str(tmp_path / "qq") and q.roots == [str(folder)] and q.max_per_hour == 3
    assert q.min_rank == dg.model.rank("MEDIUM")
    bad = cdg.build(cfg(check_signatures=False, quarantine="on", quarantine_min_severity="LOW"), base=tmp_path)
    assert bad[0].responder.min_rank == dg.model.rank("HIGH") and bad[3] == ["quarantine_min_severity must be HIGH or MEDIUM; HIGH is used"]
    assert type(cdg.build(cfg(check_signatures=False, quarantine="maybe"), base=tmp_path)[0].responder).__name__ == "AlertOnly"      # only "on" switches it on


def test_describe_shows_who_wrote_the_web_mark_and_that_the_file_was_moved_and_the_details_carry_the_restore_line():
    r = rec("HIGH", "inv.pdf.exe")
    r.update(writer="browser.exe", actions=["quarantined inv.pdf.exe -> C:\\q\\x.quarantine", "restore: Move-Item -LiteralPath 'C:\\q\\x.quarantine' -Destination 'C:\\d\\inv.pdf.exe'"])
    assert cdg.describe(r) == ("inv.pdf.exe: Program downloaded from the web from example.org (written by browser.exe) [moved to quarantine] - "
                               "C:\\Users\\x\\Downloads\\inv.pdf.exe")
    assert "(written by" not in cdg.describe(rec("HIGH")) and "[moved" not in cdg.describe({**rec("HIGH"), "actions": ["quarantine skipped (x): a.exe"]})
    _s, _m, details = cdg.evaluate([r, rec("LOW", "z.exe")], [], [])
    assert details[-1] == "    restore: Move-Item -LiteralPath 'C:\\q\\x.quarantine' -Destination 'C:\\d\\inv.pdf.exe'" and sum("restore:" in d for d in details) == 1
    assert cdg.restore_lines([rec("HIGH")]) == []


def test_end_to_end_a_flagged_download_is_moved_when_quarantine_is_on_and_stays_when_it_is_off(tmp_path):
    cdg._now = datetime.now
    for mode, moved in (("on", True), ("off", False)):
        folder = tmp_path / f"d_{mode}"
        folder.mkdir()
        bad = folder / "invoice.pdf.exe"
        bad.write_bytes(b"MZ" + b"\0" * 40)
        os.utime(bad, (datetime.now().timestamp() - 300,) * 2)
        config = {"checks": {"download_guard": {"folders": [str(folder)], "store_path": str(tmp_path / f"s_{mode}.jsonl"), "check_signatures": False,
                                                "quarantine": mode, "quarantine_dir": str(tmp_path / f"q_{mode}"), "settle_seconds": 1}}}
        r = cdg.run(config)
        assert r.status == "FAIL" and bad.exists() is (not moved)
        assert any("[moved to quarantine]" in d for d in r.details) is moved and any(d.strip().startswith("restore: Move-Item") for d in r.details) is moved
        if moved:
            [kept] = [p for p in (tmp_path / "q_on").iterdir() if p.name.endswith(".quarantine")]
            assert kept.read_bytes() == b"MZ" + b"\0" * 40
            assert cdg.run(config).status == "FAIL"                                  # the finding stays visible, and nothing is moved twice
        cdg._state.update(fingerprint=None, pipeline=None)


def test_end_to_end_a_sysmon_problem_is_a_warning_line_and_a_sysmon_event_adds_the_writer(monkeypatch, tmp_path):
    from types import SimpleNamespace
    cdg._now = datetime.now
    folder = tmp_path / "d"
    folder.mkdir()
    bad = folder / "invoice.pdf.exe"
    bad.write_bytes(b"MZ" + b"\0" * 40)
    os.utime(bad, (datetime.now().timestamp() - 300,) * 2)
    answers = [SimpleNamespace(returncode=5, stdout="", stderr="ERROR: Access is denied.")]
    monkeypatch.setattr(cdg, "run_hidden", lambda *a, **k: answers.pop(0))
    config = {"checks": {"download_guard": {"folders": [str(folder)], "store_path": str(tmp_path / "s.jsonl"), "check_signatures": False,
                                            "sysmon_source": "auto", "settle_seconds": 1}}}
    r = cdg.run(config)
    assert r.status == "FAIL" and any(d.startswith("[~] sysmon_source: the Sysmon log could not be read") for d in r.details)
    xml = (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventRecordID>9</EventRecordID></System><EventData>"
           f"<Data Name='Image'>C:\\Tools\\fetch.exe</Data><Data Name='TargetFilename'>{bad}:Zone.Identifier</Data>"
           f"<Data Name='Contents'>[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://dl.example/x.exe</Data></EventData></Event>")
    answers.append(SimpleNamespace(returncode=0, stdout=xml, stderr=""))
    r = cdg.run(config)
    assert not any("sysmon_source" in d for d in r.details)                                     # the problem cleared on the next good poll
    cdg._state.update(fingerprint=None, pipeline=None)
    config["checks"]["download_guard"]["store_path"] = str(tmp_path / "s2.jsonl")              # a fresh start: the Sysmon event now arrives with the file
    answers.append(SimpleNamespace(returncode=0, stdout=xml, stderr=""))
    r = cdg.run(config)
    assert any(d.startswith("[!] invoice.pdf.exe:") and "(written by fetch.exe)" in d for d in r.details)
    assert json.loads((tmp_path / "s2.jsonl").read_text(encoding="utf-8").splitlines()[0])["writer"] == "fetch.exe"


def test_the_quarantine_uses_the_check_clock_and_a_medium_restore_line_is_shown_and_only_restore_lines(tmp_path):
    q = cdg.build(cfg(check_signatures=False, quarantine="on"), base=tmp_path)[0].responder
    assert q._clock() == NOW
    r = rec("MEDIUM", "m.exe")
    r["actions"] = ["quarantined m.exe -> C:\\q\\m", "restore: Move-Item -LiteralPath 'C:\\q\\m' -Destination 'C:\\d\\m.exe'", "quarantine skipped (x): n.exe"]
    assert cdg.restore_lines([r]) == ["    restore: Move-Item -LiteralPath 'C:\\q\\m' -Destination 'C:\\d\\m.exe'"]
    details = cdg.evaluate([r], [], [])[2]
    assert details[-1].startswith("    restore: Move-Item") and not any(d.startswith("    quarantined") or "skipped" in d for d in details)


def test_a_data_problem_found_when_building_is_shown_next_to_the_live_source_problems(tmp_path):
    config = {"checks": {"download_guard": {"folders": [str(tmp_path)], "store_path": str(tmp_path / "s.jsonl"), "check_signatures": False,
                                            "quarantine": "on", "quarantine_min_severity": "LOW", "quarantine_dir": str(tmp_path / "q")}}}
    r = cdg.run(config)
    assert r.status == "WARN" and "[~] quarantine_min_severity must be HIGH or MEDIUM; HIGH is used" in r.details


def test_a_second_record_of_the_same_file_replaces_the_first():
    first, second = {**rec("MEDIUM", "a.exe"), "key": "k"}, {**rec("HIGH", "a.exe"), "key": "k"}
    other = {**rec("MEDIUM", "b.exe"), "key": "m"}
    got = cdg.active_records(types.SimpleNamespace(recent=lambda n: [first, other, second]), 48, NOW)
    assert [(r["key"], r["severity"]) for r in got] == [("k", "HIGH"), ("m", "MEDIUM")]


def test_the_card_says_how_many_files_wait_for_a_scan(monkeypatch):
    monkeypatch.setattr(cdg, "IS_WINDOWS", True)
    pipeline = types.SimpleNamespace(run_once=lambda: [], source=None, store_errors=0, waiting=7, dropped=0)
    monkeypatch.setattr(cdg, "pipeline_for", lambda cfg: (pipeline, types.SimpleNamespace(recent=lambda n: []), None))
    assert "7 waiting for a scan engine" in cdg.run({}).message and "not scanned" not in cdg.run({}).message
    pipeline.waiting, pipeline.dropped = 0, 3
    result = cdg.run({})
    assert "waiting for" not in result.message and "3 not scanned (waiting list full)" in result.details[-1]
