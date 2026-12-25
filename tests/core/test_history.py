from datetime import datetime

import history as hist
from engine import CheckResult
from history import History, summary


def result(status, details=()):
    return CheckResult("net", status, "HIGH", "msg", list(details))


def test_failure_is_remembered_after_it_passes(tmp_path):
    h = History(tmp_path / "h.csv")
    h.record([result("FAIL", ["allowed", "\u26a0 bad thing"])], datetime(2026, 1, 1, 13, 26))
    assert h.record([result("PASS")], datetime(2026, 1, 1, 13, 30)) == ["net: FAIL cleared"]
    rows = History(tmp_path / "h.csv").unreviewed("net")
    assert len(rows) == 1 and rows[0]["cleared"] and "bad thing" in summary(rows)
    assert "failed 1" in summary(rows)


def test_repeats_add_nothing_and_new_episodes_count(tmp_path):
    h = History(tmp_path / "h.csv")
    for status in ("ERROR", "ERROR", "PASS", "ERROR"):
        h.record([result(status)])
    assert len(h.unreviewed()) == 2


def test_review_clears_the_count(tmp_path):
    h = History(tmp_path / "h.csv")
    h.record([result("WARN")])
    h.review("net")
    assert h.unreviewed() == []
    h.record([result("WARN")])
    assert h.unreviewed() == []


def test_accepted_risk_is_remembered_and_can_be_reviewed(tmp_path):
    """A WARN-RISK (accepted risk) that appears is a change the user should be able to tick off, like a WARN."""
    from ack_all import plan
    h = History(tmp_path / "h.csv")
    h.record([result("WARN-RISK", ["Windows-MCP enabled"])])
    rows = h.unreviewed("net")
    assert [r["status"] for r in rows] == ["WARN-RISK"]
    assert "accepted risk 1" in summary(rows)
    assert plan([result("WARN-RISK")], {}, h) == {"net": {"ack": False, "findings": 1, "over": [], "rows": ["1"]}}   # Ack-All counts it like a Reviewed button
    assert h.review_rows(["1"]) == 1 and h.unreviewed("net") == []                    # and marks it seen
    h.record([result("WARN-RISK", ["Windows-MCP enabled"])])   # still there next scan: nothing new
    assert h.unreviewed("net") == []


def test_damaged_file_is_set_aside(tmp_path):
    (tmp_path / "h.csv").write_text("junk\n", encoding="utf-8")
    assert History(tmp_path / "h.csv").rows == []
    assert list(tmp_path.glob("h.csv.bad-*"))

def test_engine_records_each_scan(tmp_path):
    import logging
    from engine import ScanEngine

    class Registry:
        status = "FAIL"

        def run_all(self):
            return [result(self.status)]

    reg = Registry()
    engine = ScanEngine(reg, {}, logging.getLogger("test"))
    engine.history = History(tmp_path / "h.csv")
    engine._scan()
    reg.status = "PASS"
    engine._scan()
    assert engine.history.unreviewed("net")[0]["cleared"]


def test_parent_program_is_named(monkeypatch):
    import base64
    from checks import check_suspicious_processes as sp
    blob = base64.b64encode("iex (New-Object Net.WebClient)".encode("utf-16-le")).decode()
    monkeypatch.setattr(sp, "get_powershell_command_lines", lambda: [f"parent=python.exe -m tool\tpowershell -enc {blob}"])
    issues, _ = sp.check_encoded_powershell()
    assert "started by python.exe -m tool" in issues[0]


def test_new_finding_is_recorded_while_check_stays_failed(tmp_path):
    h = History(tmp_path / "h.csv")
    h.record([result("FAIL", ["\u26a0 first"])])
    h.record([result("FAIL", ["\u26a0 first", "\u26a0 second"])])
    h.record([result("FAIL", ["\u26a0 second"])])
    rows = h.unreviewed("net")
    assert [r["detail"][-6:].strip() for r in rows] == ["first", "second"]
    assert rows[0]["cleared"] and not rows[1]["cleared"]
    assert "first" in summary(rows) and "second" in summary(rows)


def test_pid_change_is_the_same_finding(tmp_path):
    h = History(tmp_path / "h.csv")
    h.record([result("FAIL", ["[!] listener (PID 10)"])])
    h.record([result("FAIL", ["[!] listener (PID 99)"])])
    assert len(h.unreviewed()) == 1


def test_error_does_not_clear_findings(tmp_path):
    h = History(tmp_path / "h.csv")
    h.record([result("FAIL", ["\u26a0 first"])])
    h.record([result("ERROR")])
    assert not h.unreviewed()[0]["cleared"]


# ---- how long things stay, and what a review changes

def _row(n, check="a", status="WARN", seen="2026-12-01 10:00:00", reviewed="", cleared=""):
    return {**dict.fromkeys(hist.FIELDS, ""), "id": str(n), "check_id": check, "status": status, "message": f"m{n}", "first_seen": seen, "reviewed": reviewed, "cleared": cleared}


NOW = datetime(2026, 12, 25, 12, 0, 0)


def test_only_old_findings_that_you_reviewed_are_dropped(tmp_path, monkeypatch):
    h = hist.History(tmp_path / "h.csv")
    old, limit = "2026-11-25 11:59:59", "2026-11-25 12:00:00"                         # 30 days
    h.rows = [_row(1, seen=old, reviewed="x"), _row(2, seen=old), _row(3, seen=limit, reviewed="x"), _row(4, reviewed="x")]
    h._save(NOW)
    assert [r["id"] for r in hist.History(tmp_path / "h.csv").rows] == ["2", "3", "4"]
    monkeypatch.setattr(hist, "MAX_ROWS", 2)
    h._save(NOW)
    assert [r["id"] for r in hist.History(tmp_path / "h.csv").rows] == ["3", "4"]


def test_a_review_marks_the_open_findings_of_that_check_only(tmp_path):
    h = hist.History(tmp_path / "h.csv")
    h.rows = [_row(1), _row(2, "b"), _row(3, reviewed="2026-12-02 09:00:00"), _row(4, status="FAIL")]
    h._save(NOW)
    h.review("a", NOW)
    assert [r["reviewed"] for r in hist.History(tmp_path / "h.csv").rows] == ["2026-12-25 12:00:00", "", "2026-12-02 09:00:00", "2026-12-25 12:00:00"]
    assert [r["id"] for r in h.unreviewed()] == ["2"] and h.unreviewed("a") == []


def test_a_new_finding_gets_the_next_number(tmp_path):
    h = hist.History(tmp_path / "h.csv")
    h.rows = [_row(7, "b"), _row("x", "b")]
    h._save(NOW)
    h.record([CheckResult("a", "WARN", "LOW", "one", ["[~] first", "[~] second"])], NOW)
    assert [r["id"] for r in h.rows] == ["7", "x", "8", "9"]


def test_the_text_on_the_card(tmp_path):
    rows = [_row(1), _row(2, status="FAIL"), _row(3, cleared="2026-12-01 11:30:00"), {**_row(4), "detail": "d4"}]
    assert hist.summary(rows).splitlines() == ["Since you reviewed: failed 1×, warned 3×", "• 12-01 10:00 (still active): d4", "• 12-01 10:00 (cleared 11:30): m3", "• 12-01 10:00 (still active): m2", "+1 older in history/findings_history.csv"]
    assert "older" not in hist.summary(rows[:3]) and hist.summary([]) == ""
