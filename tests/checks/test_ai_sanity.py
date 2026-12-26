"""
Tests for checks/check_ai_sanity.py - the Shield's thin wrapper around the shared `ai_sanity` package.
Day files are built in a temp folder; no real activity folder is read. The package's own rules are tested with the package
(UI_Style_Template tests/test_ai_sanity.py); here: how a result becomes a CheckResult, grouping, the kept result, and failure handling.
"""

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


import history  # noqa: E402
from ai_sanity import runner  # noqa: E402
from ai_sanity.engine import RunResult  # noqa: E402
from tests.support import ROOT, load_check

cs = load_check("ai_sanity")
cs.KNOWN = ROOT / "tests" / "no-such-file.json"                       # never the owner's own list

T0 = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone(timedelta(hours=-5)))
DAY = "ai-activity-2026-12-22.jsonl"
TUNNEL = "cloudflared tunnel --url http://localhost:1"                  # signature S18 (high)
NPX = "npx -y @modelcontextprotocol/server-filesystem C:\\w"            # signature S17 (medium)


def row(i, **kw):
    base = {"record_id": f"r{i}", "ts": (T0 + timedelta(seconds=i)).isoformat(), "source": "ps7", "tool_type": "PowerShell 7",
            "actor": "unknown", "command": "Get-Date", "command_sha1": f"{i:040x}", "parent": ""}
    base.update(kw)
    return base


BASELINE = [row(100, command="Get-Date"), row(101, source="proc", command="cmd /c ver"), row(102, source="ps5", command="Get-Date"),
            row(103, source="mcpstate", command="Status: Enabled (first check)"), row(104, source="chromestate", command="Status: Enabled (first check)"),
            row(105, source="sysmon", command="notepad.exe", parent="explorer.exe")]


def write_day(folder, rows, name=DAY):
    path = Path(folder) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    return path


def config(folder, **extra):
    return {"checks": {"ai_sanity": {"activity_dir": str(folder), "allowlist_file": str(Path(folder).parent / "allow.txt"),
                                     "max_cache_age_seconds": 0, **extra}}}


@pytest.fixture(autouse=True)
def fresh_cache():
    cs._cache.update(key=None, at=0.0, result=None)
    yield


def text_of(result):
    return result.message + "\n" + "\n".join(result.details) + "\n" + result.remediation


def test_skip_when_the_folder_is_missing_or_has_no_day_files(tmp_path):
    assert cs.run(config(tmp_path / "nope")).status == "SKIP"
    (tmp_path / "empty").mkdir()
    r = cs.run(config(tmp_path / "empty"))
    assert r.status == "SKIP" and "activity_dir" in r.message


def test_pass_when_every_signature_ran_and_nothing_matched(tmp_path):
    write_day(tmp_path / "ai", BASELINE)
    r = cs.run(config(tmp_path / "ai"))
    assert r.status == "PASS" and "no findings" in r.message and r.remediation == ""
    assert any("signature(s) ran on" in d for d in r.details)


def test_a_high_finding_fails_with_its_own_marked_line_and_no_command_text(tmp_path):
    write_day(tmp_path / "ai", BASELINE + [row(2, command=TUNNEL)])
    r = cs.run(config(tmp_path / "ai"))
    assert r.status == "FAIL" and r.severity == "HIGH" and "1 high" in r.message
    first = r.details[0]
    assert first.startswith("[!] S18 [high/medium]") and DAY in first and "record r2" in first
    assert "cloudflared" not in text_of(r) and "localhost" not in text_of(r)
    assert "Check and accept" in r.remediation


def test_a_medium_only_finding_is_a_warning_with_a_tilde_line(tmp_path):
    write_day(tmp_path / "ai", BASELINE + [row(3, command=NPX)])
    r = cs.run(config(tmp_path / "ai"))
    assert r.status == "WARN" and r.severity == "MEDIUM" and r.details[0].startswith("[~] S17")
    assert "server-filesystem" not in text_of(r)


def test_an_accepted_finding_is_counted_not_hidden_and_the_check_passes(tmp_path):
    write_day(tmp_path / "ai", BASELINE + [row(2, command=TUNNEL)])
    (tmp_path / "allow.txt").write_text(f"S18 | {2:040x} | - | my own tunnel test | 2026-12-22\n", encoding="utf-8")
    r = cs.run(config(tmp_path / "ai"))
    assert r.status == "PASS" and any(d == "accepted by the allowlist: S18 x1" for d in r.details)


def test_repeats_of_one_command_are_one_line_with_a_count_and_different_commands_are_separate(tmp_path):
    same = [row(10 + i, command=TUNNEL, command_sha1="a" * 40) for i in range(4)]
    other = [row(20, command="ngrok http 80", command_sha1="b" * 40)]
    write_day(tmp_path / "ai", BASELINE + same + other)
    r = cs.run(config(tmp_path / "ai"))
    marked = [d for d in r.details if d.startswith("[!]") or d.startswith("[~]")]
    assert len([d for d in marked if "S18" in d]) == 2
    assert any("4 hit(s) of the same command" in d for d in r.details)
    assert "record r10," in next(d for d in marked if "S18" in d and "r10" in d)           # the oldest hit is the stable representative


def test_the_findings_history_keeps_one_row_per_finding_and_a_new_repeat_does_not_make_a_new_row(tmp_path):
    write_day(tmp_path / "ai", BASELINE + [row(10, command=TUNNEL, command_sha1="a" * 40)])
    before = history.findings(cs.run(config(tmp_path / "ai")))
    write_day(tmp_path / "ai", BASELINE + [row(10, command=TUNNEL, command_sha1="a" * 40), row(11, command=TUNNEL, command_sha1="a" * 40)])
    after = history.findings(cs.run(config(tmp_path / "ai")))
    assert len(before) == 1 and set(before) == set(after)                                    # same identity, counted on the line below


def test_a_signature_without_input_makes_it_not_fully_checked(tmp_path):
    write_day(tmp_path / "ai", [r for r in BASELINE if r["source"] not in ("mcpstate", "chromestate")])
    r = cs.run(config(tmp_path / "ai"))
    assert r.status == "WARN" and "NOT FULLY CHECKED" in r.message
    assert any(d.startswith("[~] not fully checked:") and "no rows from its input" in d for d in r.details)


def test_findings_and_a_problem_together_say_both(tmp_path):
    write_day(tmp_path / "ai", [r for r in BASELINE if r["source"] not in ("mcpstate", "chromestate")] + [row(2, command=TUNNEL)])
    r = cs.run(config(tmp_path / "ai"))
    assert r.status == "FAIL" and "1 high" in r.message and "NOT FULLY CHECKED" in r.message


def test_a_changed_rule_file_fails_and_says_how_to_restore(tmp_path):
    fake = RunResult(integrity=["S05.toml changed since the manifest was written"])
    r = cs.build_result(fake)
    assert r.status == "FAIL" and "no longer matches the manifest" in r.message
    assert r.details[0].startswith("[!] not fully checked: rule file: S05.toml") and "restore" in r.remediation.lower()


def test_only_the_first_groups_are_listed_and_the_rest_are_counted(tmp_path):
    many = [row(200 + i, command=f"ngrok http {i}", command_sha1=f"{i + 1:040x}") for i in range(20)]
    write_day(tmp_path / "ai", BASELINE + many)
    r = cs.run(config(tmp_path / "ai"))
    marked = [d for d in r.details if d.startswith("[!]")]
    assert len(marked) == cs.SHOWN and any(d.startswith("... and 5 more finding group(s)") for d in r.details)


def test_an_unchanged_folder_is_not_run_again_but_a_new_row_an_allowlist_or_age_zero_is(tmp_path, monkeypatch):
    calls = []
    real = runner.run_folder
    monkeypatch.setattr(runner, "run_folder", lambda *a, **k: calls.append(1) or real(*a, **k))
    write_day(tmp_path / "ai", BASELINE)
    cfg = config(tmp_path / "ai", max_cache_age_seconds=900)
    cs.run(cfg), cs.run(cfg)
    assert len(calls) == 1                                                                  # second scan reused the result
    write_day(tmp_path / "ai", BASELINE + [row(2, command=TUNNEL)])
    assert cs.run(cfg).status == "FAIL" and len(calls) == 2                                 # the file changed
    (tmp_path / "allow.txt").write_text(f"S18 | {2:040x} | - | mine | 2026-12-22\n", encoding="utf-8")
    assert cs.run(cfg).status == "PASS" and len(calls) == 3                                 # the allowlist changed
    cs.run(config(tmp_path / "ai")), cs.run(config(tmp_path / "ai"))
    assert len(calls) == 5                                                                  # max_cache_age_seconds = 0: every scan runs


def test_the_kept_result_expires_by_age(tmp_path, monkeypatch):
    calls = []
    real = runner.run_folder
    monkeypatch.setattr(runner, "run_folder", lambda *a, **k: calls.append(1) or real(*a, **k))
    write_day(tmp_path / "ai", BASELINE)
    cfg = config(tmp_path / "ai", max_cache_age_seconds=900)
    cs.run(cfg)
    cs._cache["at"] -= 901
    cs.run(cfg)
    assert len(calls) == 2


def test_an_engine_failure_or_a_missing_package_is_an_error_result_not_an_exception(tmp_path, monkeypatch):
    write_day(tmp_path / "ai", BASELINE)
    monkeypatch.setattr(runner, "run_folder", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    r = cs.run(config(tmp_path / "ai"))
    assert r.status == "ERROR" and "RuntimeError: boom" in r.message
    monkeypatch.setitem(sys.modules, "ai_sanity", None)                                     # `import ai_sanity` now raises ImportError
    monkeypatch.delitem(sys.modules, "ai_sanity.runner", raising=False)
    r = cs.run(config(tmp_path / "ai"))
    assert r.status == "ERROR" and "missing or damaged" in r.message


def test_a_bad_max_files_setting_is_an_error_result(tmp_path):
    write_day(tmp_path / "ai", BASELINE)
    assert cs.run(config(tmp_path / "ai", max_files="many")).status == "ERROR"


def test_defaults_are_generic_paths_and_the_check_is_read_only(tmp_path):
    assert all("%USERPROFILE%" in cs.DEFAULTS[k] for k in ("activity_dir", "allowlist_file"))
    write_day(tmp_path / "ai", BASELINE + [row(2, command=TUNNEL)])
    before = sorted((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in (tmp_path / "ai").iterdir())
    cs.run(config(tmp_path / "ai"))
    assert sorted((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in (tmp_path / "ai").iterdir()) == before
    assert not (tmp_path / "allow.txt").exists() and os.listdir(tmp_path) == ["ai"]


def test_the_shipped_package_passes_its_own_selftest_here():
    from ai_sanity.loader import DEFAULT_FOLDER, load_signatures
    from ai_sanity.selftest import run_all
    loaded = load_signatures(DEFAULT_FOLDER)
    assert not loaded.problems and not loaded.integrity and run_all(loaded.signatures) == []


def test_groups_of_the_same_severity_are_listed_newest_first_and_high_before_medium(tmp_path):
    rows = [row(10, command="ngrok http 1", command_sha1="1" * 40), row(50, command="ngrok http 2", command_sha1="2" * 40),
            row(30, command=NPX, command_sha1="3" * 40)]
    write_day(tmp_path / "ai", BASELINE + rows)
    marked = [d for d in cs.run(config(tmp_path / "ai")).details if d[:3] in ("[!]", "[~]")]
    assert [("record r50" in d, "record r10" in d, "record r30" in d) for d in marked] == [(True, False, False), (False, True, False), (False, False, True)]


def test_max_files_limits_how_many_day_files_are_read(tmp_path):
    write_day(tmp_path / "ai", BASELINE + [row(2, command=TUNNEL)], name="ai-activity-2026-12-21.jsonl")          # the older day has the tunnel
    write_day(tmp_path / "ai", BASELINE, name="ai-activity-2026-12-22.jsonl")
    assert cs.run(config(tmp_path / "ai", max_files=1)).status == "PASS"
    assert cs.run(config(tmp_path / "ai", max_files=2)).status == "FAIL"


def test_more_skipped_rows_than_the_sample_shows_are_another_event():
    sample = [{"file": DAY, "line": 1, "reason": "field too long: location"}]
    few, many = (RunResult(quarantined=n, quarantine_sample=sample) for n in (1, 50))
    assert cs._skipped_key(few) != cs._skipped_key(many) and cs._skipped_key(few) == cs._skipped_key(RunResult(quarantined=1, quarantine_sample=list(sample)))


def test_a_long_command_is_a_row_like_any_other():
    from ai_sanity.records import TEXT_LIMITS, from_row
    row = {"ts": "2026-05-20T12:00:00+00:00", "source": "ps7", "command": "x" * 100_000}
    assert from_row(row, "f", 1)[0].command == row["command"] and TEXT_LIMITS["command"] == 100_000
    assert from_row({**row, "command": "x" * 100_001}, "f", 1) == (None, "field too long: command")
