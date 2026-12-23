"""The approvals log: no valid row means no permission."""
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import approvals as ap                                      # noqa: E402

NOW = datetime(2026, 12, 23, 13, 30, tzinfo=timezone(timedelta(hours=-5)))


@pytest.fixture
def log(tmp_path):
    return ap.ApprovalLog(tmp_path / "a", clock=lambda: NOW)


def give(log, decision="approved", app="App", action="send", **kw):
    return log.record(app, action, decision, **{"scope": "test", **kw})


def test_the_default_place_is_one_folder_outside_every_project():
    assert ap.default_folder({"USERPROFILE": "C:\\Users\\x"}).parts[-2:] == ("EverydayAI", "approvals")
    assert ap.default_folder({"HOME": "/h"}) == Path("/h/EverydayAI/approvals")


def test_nothing_is_allowed_until_it_is_recorded_for_that_program_and_action(log):
    assert not log.allows("App", "send") and log.rows() == [] and not log.folder.exists()
    give(log)
    assert log.allows("App", "send") and not log.allows("App", "delete") and not log.allows("Other", "send")


def test_the_newest_decision_wins_and_every_row_is_kept(log):
    for decision, expected in (("approved", True), ("revoked", False), ("approved", True), ("denied", False)):
        give(log, decision)
        assert log.allows("App", "send") is expected
    assert [r["decision"] for r in log.rows()] == ["approved", "revoked", "approved", "denied"] and log.problem() == ""


def test_a_session_permission_is_only_a_record_and_does_not_hide_a_standing_one(log):
    give(log, lasts="session")
    assert not log.allows("App", "send")
    give(log)
    give(log, lasts="session")
    assert log.allows("App", "send")


def test_an_expiry_ends_the_permission_and_an_unreadable_one_is_refused(log):
    give(log, expires=(NOW + timedelta(minutes=1)).isoformat())
    assert log.allows("App", "send")
    give(log, expires=NOW.isoformat())
    assert not log.allows("App", "send")
    with pytest.raises(ValueError):
        give(log, expires="next week")
    assert len(log.rows()) == 2


@pytest.mark.parametrize("bad", [{"decision": "maybe"}, {"lasts": "forever"}, {"app": " "}, {"action": ""}, {"scope": ""}])
def test_an_incomplete_row_is_refused_and_nothing_is_written(log, bad):
    with pytest.raises(ValueError):
        give(log, **bad)
    assert log.rows() == []


def test_an_edited_shortened_deleted_or_hand_added_log_allows_nothing_and_takes_no_new_rows(log):
    give(log, "denied")
    give(log)
    good = log.path.read_text(encoding="utf-8")
    first, second = good.splitlines()
    hand = json.dumps({"app": "App", "action": "send", "decision": "approved", "lasts": "standing"})
    for text in (good.replace('"send"', '"delete"'), first + "\n", good + hand + "\n", good + "junk\n", hand + "\n" + good):
        log.path.write_text(text, encoding="utf-8")
        assert log.problem() and not log.allows("App", "send") and not log.allows("App", "delete")
        with pytest.raises(RuntimeError):
            give(log)
        assert log.path.read_text(encoding="utf-8") == text
    log.path.unlink()
    assert log.problem() == "the approvals log is missing" and not log.allows("App", "send")
    log.path.write_text(good, encoding="utf-8")
    assert log.allows("App", "send")
    (log.folder / "chain-heads.json").write_text("{", encoding="utf-8")
    assert not log.allows("App", "send")


def test_only_one_writer_at_a_time_and_a_lock_left_by_a_crash_is_taken_over(log, monkeypatch):
    import os
    give(log)
    lock = log.folder / "approvals.jsonl.lock"
    assert not lock.exists()
    monkeypatch.setattr(ap, "LOCK_WAIT", 0.1)
    lock.write_text("")
    with pytest.raises(RuntimeError, match="another program"):
        give(log)
    assert lock.exists() and len(log.rows()) == 1
    os.utime(lock, (0, 0))
    give(log)
    assert len(log.rows()) == 2 and not lock.exists()


def test_the_listing_shows_who_what_and_whether_the_log_is_intact(log):
    give(log, scope="articles", conditions="public text only")
    text = ap.listing(log)
    assert "APPROVED" in text and "scope: articles" in text and "conditions: public text only" in text and text.endswith("1 row(s). Log intact.")
    log.path.write_text("x\n", encoding="utf-8")
    assert "PROBLEM:" in ap.listing(log)


def test_an_expiry_that_cannot_be_read_does_not_mean_never(log, monkeypatch):
    give(log)
    row = {**log.rows()[0], "expires": "soon"}
    monkeypatch.setattr(log, "rows", lambda: [row])
    assert not log.allows("App", "send")
