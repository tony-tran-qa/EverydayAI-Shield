"""The card own_files: something else wrote in the files where Shield keeps what the owner decided."""
import json

import pytest

import own_files
import review
import state_file
from tests.support import load_check

ck = load_check("own_files")


@pytest.fixture
def pc(tmp_path, monkeypatch):
    monkeypatch.setattr(ck, "ROOT", tmp_path)
    settings = tmp_path / "config.json"
    settings.write_text(json.dumps({"checks": {"one": {"enabled": True}}}), encoding="utf-8")
    own_files.start(tmp_path / "history" / "own_files.json", (settings,))
    state_file.write(tmp_path / "history" / "accepted.json", {"known": {}})
    yield tmp_path
    own_files.stop()


def add(path, change):
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_nothing_is_watched_outside_the_running_window():
    r = ck.run({})
    assert (r.status, r.severity) == ("SKIP", "HIGH") and ck.review_items({}) == []


def test_all_as_shield_left_it(pc):
    r = ck.run({"checks": {"own_files": {"severity": "LOW"}}})
    assert (r.status, r.severity, r.message, r.details) == ("PASS", "LOW", "2 file(s) in which Shield keeps what you decided are as Shield left them", [])


def test_a_change_is_red_and_says_what_it_was_until_it_is_settled(pc):
    path = pc / "history" / "accepted.json"
    add(path, lambda d: d["known"].update(evil={"reason": "private words"}))
    r = ck.run({})
    assert r.status == "FAIL" and r.message == "1 file(s) of Shield were changed, and not by Shield" and r.details[0].startswith(f"[!] {path.relative_to(pc)} (20") and r.details[1:] == ["      added: known > evil"]
    assert "private words" not in str(r) and "Check and accept" in r.remediation
    item, = ck.review_items({})
    assert "history" in item.title and "added: known > evil" in item.text and item.refuse
    for empty in (" ", None):
        with pytest.raises(review.ReviewError, match="Type a reason"):
            ck.review_accept({}, item, empty)
    assert ck.review_accept({}, item, "I did it") and ck.run({}).status == "PASS" and not ck.review_accept({}, item, "again")


def test_what_changed_again_while_the_owner_read_is_not_settled_with_it(pc, monkeypatch):
    path = pc / "history" / "accepted.json"
    add(path, lambda d: d["known"].update(mine={}))
    item, = ck.review_items({})
    add(path, lambda d: d["known"].update(evil={}))
    with pytest.raises(review.ReviewError, match="changed it again"):
        ck.review_accept({}, item, "it was me")
    with pytest.raises(review.ReviewError):
        ck.review_refuse({}, item, "")
    assert ck.run({}).details[1:] == ["      added: known > mine", "      added: known > evil"]
    settings = pc / "config.json"
    add(settings, lambda d: d["checks"].update(two={}))
    monkeypatch.setattr(own_files, "settle", lambda *a: (_ for _ in ()).throw(ValueError()))
    assert ck.run({}).message.startswith("2 file(s)")                          # the new check is not said to be fine when it changed again at that moment


def test_it_can_be_put_back(pc):
    path = pc / "history" / "accepted.json"
    before = path.read_bytes()
    add(path, lambda d: d["known"].update(evil={}))
    item, = ck.review_items({})
    assert ck.review_refuse({}, item, "") and path.read_bytes() == before and ck.run({}).status == "PASS"
    with pytest.raises(review.ReviewError, match="could not be put back"):
        ck.review_refuse({}, item, "")


def test_what_happened_while_shield_was_closed(pc):
    own_files.stop()
    add(pc / "history" / "accepted.json", lambda d: d["known"].update(evil={}))
    own_files.start(pc / "history" / "own_files.json", (pc / "config.json",))
    r = ck.run({})
    assert r.status == "FAIL" and "while Shield was not running" in r.details[0]
    item, = ck.review_items({})
    assert item.refuse == "" and "cannot be told" in item.text


def test_an_update_that_brings_a_new_check_is_said_and_stays_green(pc):
    add(pc / "config.json", lambda d: d["checks"].update(two={"enabled": True}, three={"enabled": False}))
    r = ck.run({})
    assert r.status == "PASS" and r.details == ["config.json got the settings of a new check: two, three"] and ck.run({}).details == []
    add(pc / "config.json", lambda d: d["checks"]["one"].update(enabled=False))
    r = ck.run({})
    assert r.status == "FAIL" and "      changed: checks > one > enabled: true -> false" in r.details


def test_many_changes_are_cut(pc):
    for n in range(8):
        state_file.write(pc / "history" / f"f{n}.json", {})
        (pc / "history" / f"f{n}.json").write_text('{"x": 1}')
    r = ck.run({})
    assert r.message.startswith("8 file(s)") and r.details[-1] == "... and 2 more" and sum(d.startswith("[!]") for d in r.details) == 6


def test_a_file_somewhere_else_is_named_in_full(pc, tmp_path_factory):
    path = tmp_path_factory.mktemp("else") / "b.json"
    state_file.write(path, {})
    path.write_text("[1]")
    assert str(path) in ck.run({}).details[0]
