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


# ---- limited approvals (numbered, with an end)

def limited(tmp_path):
    return ap.ApprovalLog(tmp_path / "lim", clock=lambda: datetime(2026, 3, 10, 9, 0).astimezone())


def test_numbers_go_up_and_ignore_other_rows(tmp_path):
    log = limited(tmp_path)
    log.record("P", "x", "approved", scope="s")
    assert [log.give("w", ["push"], "s", 1)["id"] for _ in range(2)] == ["A-0001", "A-0002"]
    log.take_back("A-0001", "stop")
    assert log.give("w", ["push"], "s", 1)["id"] == "A-0003" and log.problem() == ""
    assert ap.next_id([{"id": "A-0999"}, {"id": "A-10000"}, {"id": "xA-99999"}, {}]) == "A-10001"


def test_a_limited_row_never_grants_anything_to_a_program(tmp_path):
    log = limited(tmp_path)
    log.give("w", ["push"], "s", 1, app="P")
    assert not log.allows("P", "work") and not log.allows("P", "push")


def test_give_checks_its_input(tmp_path):
    log = limited(tmp_path)
    good = {"words": "w", "covers": ["push"], "scope": "s", "hours": 1}
    for bad in ({"words": " "}, {"scope": ""}, {"covers": []}, {"hours": 0}, {"hours": 24.1}, {"uses": -1}, {"decision": "revoked"}):
        with pytest.raises(ValueError):
            log.give(**{**good, **bad})
    assert log.rows() == []
    row = log.give(**{**good, "hours": 24, "covers": ["send", "push", "send"]})
    assert row["covers"] == ["push", "send"] and row["expires"][:16] == "2026-03-11T09:00" and row["strength"] == "reported" and row["lasts"] == "limited"
    with pytest.raises(ValueError):
        log.take_back("A-0009")


def test_a_damaged_log_takes_no_new_number(tmp_path):
    log = limited(tmp_path)
    log.give("w", ["push"], "s", 1)
    log.path.write_text(log.path.read_text(encoding="utf-8").replace("push", "send"), encoding="utf-8")
    with pytest.raises(RuntimeError):
        log.give("w", ["push"], "s", 1)
    assert not list(log.folder.glob("*.lock"))


def test_listing_shows_the_number_and_what_it_covers(tmp_path):
    log = limited(tmp_path)
    log.give("w", ["push"], "s", 1)
    assert "A-0001" in ap.listing(log) and "covers: push" in ap.listing(log)


# ---- the owner's own check of a numbered row

def test_a_review_is_a_row_of_its_own_and_grants_nothing(tmp_path):
    log = limited(tmp_path)
    given = log.give("push", ["push"], "one project", 1)
    row = log.review("A-0001", "confirmed")
    assert row["decision"] == "confirmed" and row["lasts"] == "review" and (row["app"], row["scope"]) == (given["app"], "one project")
    assert log.problem() == "" and not log.allows(given["app"], "work") and log.rows()[0] == given
    assert ap.next_id(log.rows()) == "A-0002"


def test_the_newest_review_counts(tmp_path):
    log = limited(tmp_path)
    log.give("push", ["push"], "p", 1)
    log.give("send", ["send"], "p", 1)
    assert ap.reviews(log.rows()) == {}
    log.review("A-0001", "disputed")
    log.review("A-0001", "confirmed")
    assert ap.reviews(log.rows()) == {"A-0001": "confirmed"}
    assert ap.reviews([{"lasts": "review", "decision": "confirmed"}]) == {}


def test_a_review_needs_a_known_number_and_a_known_word(tmp_path):
    log = limited(tmp_path)
    log.give("push", ["push"], "p", 1)
    log.record("App", "x", "approved", scope="s")
    for number, word in (("A-0009", "confirmed"), (None, "confirmed"), ("A-0001", "approved")):
        with pytest.raises(ValueError):
            log.review(number, word)
    assert len(log.rows()) == 2


def test_a_review_of_a_damaged_log_is_refused(tmp_path):
    log = limited(tmp_path)
    log.give("push", ["push"], "p", 1)
    log.path.write_text(log.path.read_text().replace("push", "send"))
    with pytest.raises(RuntimeError):
        log.review("A-0001", "confirmed")
