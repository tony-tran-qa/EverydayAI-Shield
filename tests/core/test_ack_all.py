"""Ack-All: marks warnings as seen, and a FAIL or ERROR only when it is over."""
import logging
from datetime import datetime

import ack_all
from engine import CheckResult
from history import History


def res(check_id, status, details=()):
    return CheckResult(check_id, status, "HIGH", "msg", list(details))


class Waiting:
    """A check module that waits for the user (has acknowledge())."""
    def __init__(self, lines=("Claude 1 -> 2",), error=None):
        self.calls, self.lines, self.error = 0, list(lines), error

    def acknowledge(self, config):
        self.calls += 1
        if self.error:
            raise self.error
        return self.lines


def item(ack, findings=0, over=(), rows=()):
    return {"ack": ack, "findings": findings, "over": list(over), "rows": list(rows)}


def log():
    return logging.getLogger("test-ack-all")


def test_plan_takes_waiting_warn_only():
    mods = {"upd": Waiting(), "net": object()}
    results = [res("upd", "WARN"), res("net", "WARN"), res("other", "PASS")]
    assert ack_all.plan(results, mods, None) == {"upd": item(True)}


def test_plan_ignores_fail_and_error_even_with_acknowledge():
    mods = {c: Waiting() for c in ("a", "b", "c")}
    results = [res("a", "FAIL"), res("b", "ERROR"), res("c", "WARN-RISK")]
    assert ack_all.plan(results, mods, None) == {}    # no history rows, and WARN-RISK is not a waiting check


def test_plan_counts_unreviewed_accepted_risk_and_apply_marks_it_seen(tmp_path):
    h = History(tmp_path / "h.csv")
    h.record([res("mcp", "WARN-RISK", ["Windows-MCP enabled"]), res("ports", "FAIL")], datetime(2026, 1, 1, 10, 0))
    todo = ack_all.plan([res("mcp", "WARN-RISK"), res("ports", "FAIL")], {}, h)
    assert todo == {"mcp": item(False, 1, rows=["1"])}
    done, failed = ack_all.apply(todo, {}, {}, h, logging.getLogger("t"))
    assert done == ["mcp"] and not failed
    assert not h.unreviewed("mcp") and h.unreviewed("ports")


def test_plan_counts_unreviewed_warn_history_only(tmp_path):
    h = History(tmp_path / "h.csv")
    h.record([res("net", "WARN"), res("ports", "FAIL")], datetime(2026, 1, 1, 10, 0))
    todo = ack_all.plan([res("net", "PASS"), res("ports", "PASS")], {}, h)
    assert todo == {"net": item(False, 1, rows=["1"])}


def test_plan_merges_waiting_and_history_for_one_check(tmp_path):
    h = History(tmp_path / "h.csv")
    h.record([res("upd", "WARN")], datetime(2026, 1, 1, 10, 0))
    todo = ack_all.plan([res("upd", "WARN")], {"upd": Waiting()}, h)
    assert todo == {"upd": item(True, 1, rows=["1"])}


def test_describe_names_each_check():
    text = ack_all.describe({"claude_desktop_update": item(True, 2),
                             "ollama_activity": item(False, 1)})
    assert "Claude Desktop Update: waiting warning, 2 earlier warning(s)" in text
    assert "Ollama Activity: 1 earlier warning(s)" in text


def test_apply_acknowledges_and_reviews_warn_rows(tmp_path):
    h = History(tmp_path / "h.csv")
    h.record([res("upd", "WARN"), res("net", "WARN")], datetime(2026, 1, 1, 10, 0))
    mods = {"upd": Waiting()}
    todo = ack_all.plan([res("upd", "WARN"), res("net", "WARN")], mods, h)
    done, failed = ack_all.apply(todo, mods, {}, h, log())
    assert sorted(done) == ["net", "upd"] and failed == []
    assert mods["upd"].calls == 1
    assert h.unreviewed() == []
    assert History(tmp_path / "h.csv").unreviewed() == []   # saved to disk


def test_a_fail_that_is_over_is_marked_with_the_warnings(tmp_path):
    h = History(tmp_path / "h.csv")
    h.record([res("net", "FAIL", ["\u26a0 bad"])], datetime(2026, 1, 1, 10, 0))
    h.record([res("net", "WARN", ["\u26a1 odd"])], datetime(2026, 1, 1, 10, 5))
    todo = ack_all.plan([res("net", "PASS")], {}, h)
    ack_all.apply(todo, {}, {}, h, log())
    assert h.unreviewed() == []                               # the FAIL is over: the next look found it gone


def test_a_fail_or_an_error_that_is_still_there_stays_open_and_one_that_is_over_is_named(tmp_path):
    h, at = History(tmp_path / "h.csv"), datetime(2026, 1, 1, 10, 0)
    h.record([res("net", "FAIL", ["\u26a0 one", "\u26a0 two", "\u26a0 three"]), res("clip", "ERROR"), res("ports", "ERROR")], at)
    h.record([res("net", "FAIL", ["\u26a0 three"]), res("clip", "PASS")], at)
    todo = ack_all.plan([res("net", "FAIL"), res("clip", "PASS"), res("ports", "ERROR")], {}, h)
    assert {c: (t["findings"], t["over"]) for c, t in todo.items()} == {"net": (0, ["FAIL", "FAIL"]), "clip": (0, ["ERROR"])}
    assert ack_all.describe(todo).splitlines() == ["\u2022 Net: 2 FAIL that are over", "\u2022 Clip: 1 ERROR that is over"]
    ack_all.apply(todo, {}, {}, h, log())
    assert [(r["check_id"], r["detail"]) for r in h.unreviewed()] == [("net", "\u26a0 three"), ("ports", "msg")]
    assert ack_all.plan([], {}, h) == {}


def test_only_what_was_shown_is_marked(tmp_path):
    """A scan can finish while the question is open."""
    h, at = History(tmp_path / "h.csv"), datetime(2026, 1, 1, 10, 0)
    h.record([res("net", "WARN"), res("ports", "FAIL")], at)
    todo = ack_all.plan([], {}, h)
    h.record([res("net", "WARN", ["[~] a new one"]), res("ports", "PASS")], at)
    ack_all.apply(todo, {}, {}, h, log())
    assert [(r["check_id"], r["status"], r["detail"]) for r in h.unreviewed()] == [("ports", "FAIL", "msg"), ("net", "WARN", "[~] a new one")]


def test_one_failing_check_does_not_stop_the_rest(tmp_path):
    h = History(tmp_path / "h.csv")
    mods = {"bad": Waiting(error=OSError("disk full")), "good": Waiting()}
    todo = ack_all.plan([res("bad", "WARN"), res("good", "WARN")], mods, h)
    done, failed = ack_all.apply(todo, mods, {}, h, log())
    assert done == ["good"] and failed == ["bad"]
    assert mods["good"].calls == 1


def test_apply_without_history():
    mods = {"upd": Waiting()}
    done, failed = ack_all.apply({"upd": item(True)}, mods, {}, None, log())
    assert done == ["upd"] and failed == []


def test_apply_logs_each_acknowledged_line_and_a_summary(caplog):
    mods = {"upd": Waiting(lines=["a", "b"])}
    with caplog.at_level(logging.INFO, logger="test-ack-all"):
        ack_all.apply({"upd": item(True)}, mods, {}, None, log())
    text = caplog.text
    assert "Acknowledged upd: a" in text and "Acknowledged upd: b" in text
    assert "1 done, 0 failed" in text


def test_review_rows_returns_the_count_and_is_idempotent(tmp_path):
    h = History(tmp_path / "h.csv")
    h.record([res("net", "WARN")], datetime(2026, 1, 1, 10, 0))
    assert h.review_rows(["1", "9"]) == 1
    assert h.review_rows(["1"]) == h.review_rows([]) == 0
