"""The results of the last scan, shown at the next start: kept whole, and ignored when anything about the file is odd."""
import json
from pathlib import Path

import pytest

import last_state
from engine import CheckResult

ALL = {"a", "b"}
TWO = [CheckResult("a", "WARN", "LOW", "m", ["[~] é", 5], remediation="do"), CheckResult("b", "PASS", "HIGH", "fine")]


def test_what_is_saved_comes_back(tmp_path):
    path = tmp_path / "new" / "last.json"
    last_state.save(path, TWO, "2026-01-05 10:00:00")
    got, when = last_state.load(path, CheckResult, ALL)
    assert when == "2026-01-05 10:00:00" and [(r.check_id, r.status, r.severity, r.message, r.details, r.remediation) for r in got] == [
        ("a", "WARN", "LOW", "m", ["[~] é", "5"], "do"), ("b", "PASS", "HIGH", "fine", [], "")]
    assert [p.name for p in path.parent.iterdir()] == ["last.json"]
    only, _when = last_state.load(path, CheckResult, {"b"})                         # a check that is gone is not shown
    assert [r.check_id for r in only] == ["b"] and last_state.load(path, CheckResult, set()) == ([], "")


def write(tmp_path, change):
    path = tmp_path / "x.json"
    last_state.save(path, TWO, "t")
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.mark.parametrize("change", [
    lambda d: d.update(version=2), lambda d: d.pop("version"), lambda d: d.update(when=5), lambda d: d.update(results="x"), lambda d: d.update(results=[1]),
    lambda d: d["results"][0].pop("status"), lambda d: d["results"][0].update(details="text"), lambda d: d["results"][1].update(message=None)])
def test_an_odd_file_counts_as_none(tmp_path, change):
    assert last_state.load(write(tmp_path, change), CheckResult, ALL) == ([], "")


def test_missing_damaged_and_huge_files_count_as_none(tmp_path, monkeypatch):
    path = tmp_path / "x.json"
    assert last_state.load(path, CheckResult, ALL) == ([], "")
    path.write_bytes(b"\xff{")
    assert last_state.load(path, CheckResult, ALL) == ([], "")
    last_state.save(path, TWO, "t")
    monkeypatch.setattr(last_state, "MAX_BYTES", 10)
    assert last_state.load(path, CheckResult, ALL) == ([], "")


def test_a_folder_that_cannot_be_written_is_an_oserror(tmp_path):
    (tmp_path / "file").write_text("x")
    with pytest.raises(OSError):
        last_state.save(tmp_path / "file" / "x.json", TWO, "t")


@pytest.mark.parametrize("statuses, want", [([], "UNKNOWN"), (["PASS", "SKIP"], "PASS"), (["PASS", "ERROR"], "WARN"), (["WARN", "PASS"], "WARN"),
                                            (["WARN-RISK", "WARN"], "WARN-RISK"), (["FAIL", "WARN-RISK", "ERROR"], "FAIL")])
def test_the_worst_status_counts(statuses, want):
    assert last_state.overall([CheckResult("x", s, "LOW", "m") for s in statuses]) == want


def test_the_file_stays_out_of_git():
    root = Path(__file__).resolve().parent.parent
    assert '"history" / "last_results.json"' in (root / "everydayai-shield.py").read_text(encoding="utf-8")
    assert "history/" in (root / ".gitignore").read_text(encoding="utf-8").splitlines()
