"""chat_permits.py: what a chat of an AI tool may delete and stop, after the owner signed it."""
import json
from datetime import datetime, timedelta

import pytest

import chat_permits as cp
from ai_evidence.linking import load_needs
from own_signature.book import Book, BookError
from tests.support.signing_stand_in import StandIn

NOON = datetime(2026, 5, 20, 12).astimezone()
WHO = "# who: My chat | why: tidy up\n"
ASK = {"name": "My chat", "delete": ["C:\\Work\\Demo"], "programs": ["demo-app"], "days": 7, "why": "builds the demo"}


@pytest.fixture
def chats(tmp_path):
    box = cp.Chats(tmp_path / "chats", None, clock=lambda: box.now)
    box.now, box.hello = NOON, StandIn()
    box.book = Book(tmp_path / "signatures", box.hello, clock=lambda: box.now)
    box.book.new_key()
    return box


def allowed(chats, **more):
    chats.ask({**ASK, **more})
    return chats.allow([f.request for f in chats.look() if f.request])


@pytest.mark.parametrize("change, says", [
    ({"name": ""}, "plain name"), ({"name": "a|b"}, "plain name"), ({"name": "x" * 60}, "plain name"), ({"why": " "}, "plain name"), ({"days": 0}, "1 to 31"), ({"days": 32}, "1 to 31"), ({"days": True}, "1 to 31"), ({"days": 1.5}, "1 to 31"),
    ({"delete": [], "programs": []}, "names nothing"), ({"programs": ["demo-app"] * 20}, "too much"), ({"delete": "C:\\Work\\Demo"}, "cannot be read"), ({"more": 1}, "cannot be read"), ({"programs": [5]}, "cannot be read"),
    *(({"delete": [d]}, "two folders deep") for d in ("C:\\", "C:\\Work", "Work\\Demo", "\\\\server\\a\\b", "C:\\Work\\..\\x", "C:\\Work\\*", "C:/Work/Demo", "C:\\Work\\Demo\\")),
    *(({"delete": [d]}, "takes in too much") for d in ("C:\\Windows\\Temp", "C:\\Program Files\\x", "C:\\Users\\me", "C:\\Users\\me\\Documents")), *(({"delete": [d]}, "keys, settings") for d in ("C:\\Users\\me\\x\\.claude", "C:\\Work\\Demo\\.git", "C:\\Users\\me\\EverydayAI\\x")),
    *(({"programs": [p]}, "must be its own") for p in ("python", "claude", "app", "Demo-App", "a b c d e", "*demo*"))])
def test_a_request_that_takes_in_too_much_is_not_written(chats, change, says):
    with pytest.raises(ValueError, match=says):
        chats.ask({**ASK, **change})
    assert chats.look() == [] and not chats.root.exists()


def test_from_the_request_to_the_signature(chats):
    chats.ask(ASK)
    one, = chats.look()
    assert (one.name, one.request, one.permit, one.changed) == ("My chat", ASK, None, False) and chats.permits() == {}
    signed, (permit,) = chats.allow([ASK])
    assert signed.text == "My chat may delete inside C:\\Work\\Demo and stop demo-app, until 2026-05-27 12:00" and chats.hello.asked.count("sign") == 1
    one, = chats.look()
    assert one.request is None and one.permit == permit and (permit.since, permit.until) == (NOON, NOON + timedelta(days=7)) and chats.permits() == {"My chat": [permit]}


def test_what_is_signed_is_what_was_shown(chats):
    chats.ask(ASK)
    chats.ask({**ASK, "delete": ["C:\\Work\\Other"]})                               # after the question was shown
    with pytest.raises(BookError, match="something else now"):
        chats.allow([ASK])
    with pytest.raises(BookError):
        chats.allow([])
    chats.hello.no["sign"] = __import__("own_signature.hello", fromlist=["HelloError"]).HelloError("You said no", "UserCanceled")
    with pytest.raises(BookError, match="You said no"):
        chats.allow([{**ASK, "delete": ["C:\\Work\\Other"]}])
    assert chats.permits() == {}


@pytest.mark.parametrize("change", [{"delete": ["C:\\Work"]}, {"until": "2099-01-01T00:00:00+00:00"}, {"programs": ["everydayai-shield"]}, {"name": "Another chat"}])
def test_a_permission_that_is_changed_later_does_not_count(chats, change):
    allowed(chats)
    path, = chats.root.glob("*.permit.json")
    path.write_text(json.dumps({**json.loads(path.read_text()), **change}))
    one, = chats.look()
    assert one.changed and one.permit is None and chats.permits() == {}
    path.write_text("{")
    assert chats.look()[0].changed and chats.permits() == {}


def test_a_permission_that_somebody_only_wrote_does_not_count(chats):
    allowed(chats)
    path, = chats.root.glob("*.permit.json")
    made = {**json.loads(path.read_text()), "name": "Another chat"}
    (chats.root / f"{cp._file('Another chat')}.{cp.digest(cp._plain(made))[:8]}.permit.json").write_text(json.dumps(made))
    assert sorted((f.name, f.changed) for f in chats.look()) == [("Another chat", True), ("My chat", False)]


def test_a_newer_one_takes_the_place_of_the_one_before_from_then_on(chats):
    allowed(chats)
    chats.now = NOON + timedelta(hours=1)
    allowed(chats, delete=["C:\\Work\\Other"], days=1)
    first, second = chats.permits()["My chat"]
    assert (first.delete, first.since, first.until) == (("C:\\Work\\Demo",), NOON, chats.now) and (second.delete, second.until) == (("C:\\Work\\Other",), chats.now + timedelta(days=1))
    run = lambda folder, minutes: cp.covered(f"{WHO}Remove-Item {folder}\\x -Recurse", NOON + timedelta(minutes=minutes), chats.permits(), load_needs())      # noqa: E731
    assert [run("C:\\Work\\Demo", 30), run("C:\\Work\\Demo", 61), run("C:\\Work\\Other", 30), run("C:\\Work\\Other", 61)] == [True, False, False, True]
    assert chats.look()[0].permit == second


def test_you_can_take_it_back_and_what_it_covered_before_stays_covered(chats):
    allowed(chats)
    chats.now = NOON + timedelta(minutes=10)
    pins = chats.hello.asked.count("sign")
    assert chats.end("My chat") and not chats.end("My chat") and not chats.end("Nobody") and chats.hello.asked.count("sign") == pins
    run = lambda minutes: cp.covered(WHO + "Remove-Item C:\\Work\\Demo\\x -Recurse", NOON + timedelta(minutes=minutes), chats.permits(), load_needs())          # noqa: E731
    assert run(5) and not run(11)
    mark, = chats.root.glob("*.ended")
    mark.write_text("2099-01-01T00:00:00+00:00")                                  # later than what was signed: that does not make it longer
    assert not run(7 * 1440 + 1)
    mark.write_text("odd")
    assert not run(5)
    chats.now += timedelta(minutes=1)
    allowed(chats)                                                                # the chat asks again, and you sign again
    assert run(20) and next(chats.root.glob("*.permit.json")).unlink() is None


def test_when_the_signatures_are_not_in_order_nothing_counts(chats):
    allowed(chats)
    lines = chats.book.folder / "signatures.jsonl"
    lines.write_bytes(lines.read_bytes().replace(b"Demo", b"Demi"))
    assert chats.permits() == {}


@pytest.mark.parametrize("command, minutes, inside", [
    (WHO + "Remove-Item C:\\Work\\Demo\\x -Recurse", 1, True), (WHO + "Stop-Process -Name demo-app; Remove-Item C:\\Work\\Demo\\x -Recurse", 1, True), (WHO + "Remove-Item C:\\Work\\Demo\\x -Recurse", -1, False), (WHO + "Remove-Item C:\\Work\\Demo\\x -Recurse", 7 * 1440, True),
    (WHO + "Remove-Item C:\\Work\\Demo\\x -Recurse", 7 * 1440 + 1, False), ("Remove-Item C:\\Work\\Demo\\x -Recurse", 1, False), (WHO.replace("My", "Other") + "Remove-Item C:\\Work\\Demo\\x -Recurse", 1, False), (WHO + "Remove-Item C:\\x -Recurse", 1, False),
    (WHO + "Remove-Item C:\\Work\\Demo\\x -Recurse\ngit push", 1, False), (WHO + "pip install x", 1, False), (WHO + "schtasks /delete /tn demo-app", 1, False), (WHO + "Stop-Service demo-app", 1, False), (WHO + "Stop-Process -Id 5", 1, False)])
def test_what_is_covered(chats, command, minutes, inside):
    allowed(chats)
    assert cp.covered(command, NOON + timedelta(minutes=minutes), chats.permits(), load_needs()) is inside


def test_the_command_line_only_asks(chats, capsys):
    assert cp.main(["--name", "My chat", "--delete", "C:\\Work\\Demo\\", "--program", "Demo-App", "--why", "builds the demo"], chats) == 0
    assert "Nothing is allowed until the owner signs it" in capsys.readouterr().out and chats.look()[0].request == ASK and chats.permits() == {}
    assert cp.main(["--name", "My chat", "--delete", "C:\\", "--why", "x"], chats) == 2 and "Not asked" in capsys.readouterr().out


def test_an_odd_file_is_named_and_stops_nothing(chats):
    chats.ask(ASK)
    (chats.root / "odd.request.json").write_text("[")
    (chats.root / "other.request.json").write_text(json.dumps(ASK))
    assert sorted(f.problem for f in chats.look()) == ["", "its file has another name", "its request cannot be read"]
