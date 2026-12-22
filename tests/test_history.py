from datetime import datetime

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
    assert plan([result("WARN-RISK")], {}, h) == {}            # Ack-All never clears an accepted risk
    assert h.review_warnings("net") == 0 and h.unreviewed("net")
    h.review("net")                                            # the per-card Reviewed button does
    assert h.unreviewed("net") == []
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
