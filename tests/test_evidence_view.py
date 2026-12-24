"""What the AI Evidence tab shows, and how the report is started."""
import subprocess
import sys
import types
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import approvals                                            # noqa: E402
import evidence_view as view                                # noqa: E402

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
    assert view.summary(found) == "4 approval(s): 2 not checked by you, 1 confirmed, 1 disputed."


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
    assert "newest" not in view.summary(one * view.SHOWN) and view.summary(one * (view.SHOWN + 1)).endswith(f"The newest {view.SHOWN} are shown.")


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
