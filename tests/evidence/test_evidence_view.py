"""What the AI Evidence tab shows, and how the report is started."""
import json
import subprocess
import sys
import types
from datetime import datetime, timedelta

import pytest

import approvals                                            # noqa: E402
import evidence_view as view                                # noqa: E402
from tests.support import ROOT

T = datetime(2026, 3, 10, 9).astimezone()


def log_in(tmp_path):
    clock = types.SimpleNamespace(now=T)
    log = approvals.ApprovalLog(tmp_path / "a", clock=lambda: clock.now)
    return log, clock


def test_every_numbered_approval_newest_first_with_its_state_and_check(tmp_path):
    log, clock = log_in(tmp_path)
    log.record("Shield", "x", "approved", scope="standing rows have no number")
    log.give("one", ["push", "delete"], "p", 1)
    log.give("two", ["send"], "q", 2, app="Tool")
    log.give("no", ["send"], "q", 2, decision="denied")
    log.give("four", ["send"], "q", 2)
    clock.now = T + timedelta(minutes=30)
    log.take_back("A-0004", "stop")
    clock.now = T + timedelta(minutes=40)
    log.take_back("A-0004", "stop again")
    log.review("A-0001", "disputed")
    log.review("A-0002", "confirmed")
    clock.now = T + timedelta(minutes=90)
    found = view.entries(log.rows(), clock.now)
    assert [(e.number, e.state, e.review) for e in found] == [
        ("A-0004", "taken back 2026-03-10 09:30", ""), ("A-0003", "the answer was no", ""),
        ("A-0002", "active until 2026-03-10 11:00", "confirmed"), ("A-0001", "ended 2026-03-10 10:00", "disputed")]
    assert found[3] == view.Entry("A-0001", "2026-03-10 09:00", "AI assistant", "delete, push", "p", "one", "ended 2026-03-10 10:00", "disputed")
    assert found[2].author == "Tool"
    assert view.summary(found) == "4 approval(s): 2 to check, 0 self-checked, 1 confirmed, 0 signed, 1 disputed."


def test_the_last_moment_still_counts():
    row = {"id": "A-0001", "lasts": "limited", "decision": "approved", "ts": T.isoformat(), "expires": T.isoformat()}
    assert view.entries([row], T)[0].state.startswith("active until")


def test_rows_with_missing_parts_do_not_break_the_page():
    rows = [{"id": "A-0001", "lasts": "limited", "decision": "approved"}, {"lasts": "limited"}, {}, {"id": "A-0002", "lasts": "limited", "decision": "approved", "ts": 5, "covers": [1]}]
    b, a = view.entries(rows, T)
    assert (a.given, a.author, a.covers, a.scope, a.words, a.state) == ("no readable time", "unknown", "nothing", "", "", "no readable end time") and b.covers == "1"


def test_summary_of_none_and_of_many():
    one = view.entries([{"id": "A-0001", "lasts": "limited", "decision": "approved"}], T)
    assert view.summary([]) == "No numbered approvals yet."
    assert "newest" not in view.summary(one * view.SHOWN) and view.summary(one * (view.SHOWN + 1)).endswith(f"The newest {view.SHOWN} of these are listed.")
    assert "newest" not in view.summary(one * (view.SHOWN + 1), "Disputed")


def entry(number, given="2026-03-10 09:00", review=""):
    return view.Entry(number, given, "AI", "push", "p", "w", "ended", review)


FOUND = [entry("A-0005", "2026-03-10 11:00"), entry("A-0004", "2026-03-10 09:00", "confirmed"), entry("A-0003", "2026-03-08 09:00", "disputed"), entry("A-0002", "2026-03-08 08:00"),
         entry("A-0001", "no readable time")]


def test_the_filter_counts_every_line():
    assert [[e.number[-1] for e in view.matching(FOUND, f)] for f in view.FILTERS] == [["5", "2", "1"], [], ["4"], [], ["3"], ["5", "4", "3", "2", "1"]]
    assert list(view.filter_labels(FOUND).values()) == ["To check (3)", "Self-checked (0)", "Confirmed (1)", "Signed (0)", "Disputed (1)", "All (5)"] and next(iter(view.FILTERS)) == view.TO_CHECK


def test_days_and_which_are_open():
    days = view.by_day(FOUND)
    assert [(d, len(items)) for d, items in days] == [("2026-03-10", 2), ("2026-03-08", 2), ("No date", 1)] and view.by_day([]) == []
    assert view.open_days(days, "2026-03-10", {}) == {"2026-03-10"} == view.open_days(days, "2026-03-11", {})
    assert view.open_days(days, "2026-03-08", {}) == {"2026-03-08"} and view.open_days([], "2026-03-10", {}) == set()
    assert view.open_days(days, "2026-03-10", {"2026-03-10": False, "2026-03-08": True, "2020-01-01": True}) == {"2026-03-08"}


def test_an_empty_list_says_where_the_lines_are():
    assert "When an AI tool" in view.empty_text([], view.TO_CHECK)
    assert view.empty_text(FOUND, view.TO_CHECK).startswith("Nothing to check") and "Choose All" in view.empty_text(FOUND, "Disputed")


def runner(out="", err="", code=0, seen=None):
    def run(args, **kw):
        if seen is not None:
            seen.append((args, kw))
        return types.SimpleNamespace(stdout=out, stderr=err, returncode=code)
    return run


def test_the_report_is_the_same_command_the_owner_could_type():
    seen = []
    got = view.make_report("C:/my project", runner("1. Which?  SHOWN\n   text\n2. What?  PARTLY SHOWN\nTrend: x\nReport: C:/r x.html\n", seen=seen))
    assert got == view.Outcome("C:/r x.html", ("1. Which?  SHOWN", "2. What?  PARTLY SHOWN"))
    args, kw = seen[0]
    assert args == [sys.executable, "-B", "-m", "ai_evidence", "C:/my project", "--days", "30"] and "shell" not in kw
    assert kw["cwd"] == str(ROOT) and kw["timeout"] == 300 and kw["stdin"] == subprocess.DEVNULL


def test_a_report_that_was_not_made_says_why():
    assert view.make_report("p", runner("", "usage\nthe project folder was not found\n", 2)) == view.Outcome("", ("No report was made: the project folder was not found",))
    assert view.make_report("p", runner("Report: x", "boom", 1)).path == ""
    assert view.make_report("p", runner("something\n")).lines == ("No report was made: something",)
    assert view.make_report("p", runner(None, None)).lines == ("No report was made: no message",)

    def fails(exc):
        def run(*_a, **_k):
            raise exc
        return run
    assert view.make_report("p", fails(subprocess.TimeoutExpired("x", 1))).lines == ("The report was stopped after 5 minutes.",)
    assert view.make_report("p", fails(FileNotFoundError())).lines == ("The report could not be started (FileNotFoundError).",)


def test_the_real_command_starts_and_its_reason_comes_back(tmp_path):
    """A folder that does not exist ends the program before it reads any record or setting."""
    assert view.make_report(tmp_path / "gone").lines[0].endswith("the project folder was not found")


@pytest.mark.parametrize("use, says", [
    ({"used": 1, "last": "2026-05-20 12:09", "wrong": []}, "Self-check: used once, last 2026-05-20 12:09. Each time after your yes, for this kind of action, and in time."),
    ({"used": 3, "last": "L", "wrong": ["expired", "used up"]}, "Self-check: used 3 times, last L. NOT AS WRITTEN: expired, used up."),
    ({"used": 0, "last": "", "wrong": []}, "Self-check: no command with this number was seen yet. The log is collected every half hour.")])
def test_what_shield_saw_of_an_approval(tmp_path, use, says):
    (tmp_path / "use.json").write_text(json.dumps({"A-0001": use}))
    known = view.used(tmp_path / "use.json")
    assert known == {"A-0001": (says, use["used"] == 1)}
    log, _clock = log_in(tmp_path)
    log.give("one", ["push"], "p", 1), log.give("two", ["push"], "p", 1)
    assert [e.use for e in view.entries(log.rows(), T, use=known)] == ["", says]


FITS, NOT, UNUSED = ("Self-check: used once.", True), ("Self-check: NOT AS WRITTEN", False), ("Self-check: no command with this number was seen yet.", False)


@pytest.mark.parametrize("covers, use, stands", [
    (["install"], FITS, "self"), (["service"], FITS, "self"), (["install", "service"], FITS, "self"), (["install"], NOT, ""), (["install"], UNUSED, ""), (["install"], None, ""),
    (["install", "delete"], FITS, ""), (["push"], FITS, ""), (["send"], FITS, ""), (["admin"], FITS, ""), (["settings"], FITS, ""), (["records"], FITS, ""), (["a kind of tomorrow"], FITS, ""), ([], FITS, ""), (None, FITS, "")])
def test_only_what_can_be_undone_and_was_used_as_written_needs_no_answer(covers, use, stands):
    row = {"id": "A-0001", "lasts": "limited", "decision": "approved", "covers": covers}
    e = view.entries([row], T, use={"A-0001": use} if use else {})[0]
    assert (e.stands, e.review, e.settled) == (stands, "", stands == "self") and [x.number for x in view.matching([e], view.SELF if stands else view.TO_CHECK)] == ["A-0001"] and not view.matching([e], view.TO_CHECK if stands else view.SELF)
    assert ("1 self-checked" in view.summary([e])) is bool(stands)


def test_the_answer_of_the_owner_stands_above_the_self_check(tmp_path):
    log, _clock = log_in(tmp_path)
    for n in range(4):
        log.give(f"{n}", ["install"], "p", 1)
    log.review("A-0001", "disputed"), log.review("A-0002", "confirmed")
    found = view.entries(log.rows(), T, {"A-0003": "changed"}, {f"A-000{n}": FITS for n in range(1, 5)})
    assert [e.stands for e in reversed(found)] == ["disputed", "confirmed", "changed", "self"]
    assert set(view.to_sign([("day", found)], {"day"})) == {"A-0002", "A-0004"}                              # it can still be signed


@pytest.mark.parametrize("held", [None, "{", "[]", '{"A-0001": {}}', '{"A-0001": 5}'])
def test_without_a_readable_note_nothing_is_said(tmp_path, held):
    if held is not None:
        (tmp_path / "use.json").write_text(held)
    assert view.used(tmp_path / "use.json") == {}
