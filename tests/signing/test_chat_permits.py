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


def allow(chats, requests):
    """What the window for all signatures does. -> (Signed, [Permit])"""
    part = chats.part(requests)
    signed, _seconds = chats.book.sign_together([part])
    chats.answered(requests)
    return signed, [cp._permit(p) for p in part.data.values()]


def allowed(chats, **more):
    chats.ask({**ASK, **more})
    return allow(chats, [f.request for f in chats.look() if f.request])


@pytest.mark.parametrize("change, says", [
    ({"name": ""}, "plain name"), ({"name": "a|b"}, "plain name"), ({"name": "x" * 60}, "plain name"), ({"why": " "}, "plain name"), ({"why": "x" * 301}, "plain name"), ({"days": 0}, "1 to 31"), ({"days": 32}, "1 to 31"), ({"days": True}, "1 to 31"), ({"days": 1.5}, "1 to 31"),
    ({"delete": [], "programs": []}, "names nothing"), ({"programs": ["demo-app"] * 20}, "too much"), ({"delete": "C:\\Work\\Demo"}, "cannot be read"), ({"more": 1}, "cannot be read"), ({"programs": [5]}, "cannot be read"),
    *(({"delete": [d]}, "two folders deep") for d in ("C:\\", "C:\\Work", "Work\\Demo", "\\\\server\\a\\b", "C:\\Work\\..\\x", "C:\\Work\\.\\x", "C:\\Work\\*", "C:/Work/Demo", "C:\\Work\\Demo\\")),
    *(({"delete": [d]}, "takes in too much") for d in ("C:\\Windows\\Temp", "C:\\Program Files\\x", "C:\\Users\\me", "C:\\Users\\me\\Documents")), *(({"delete": [d]}, "keys, settings") for d in ("C:\\Users\\me\\x\\.claude", "C:\\Work\\Demo\\.git", "C:\\Users\\me\\EverydayAI\\x")),
    *(({"programs": [p]}, "must be its own") for p in ("python", "claude", "app", "Demo-App", "a b c d e", "*demo*"))])
def test_a_request_that_takes_in_too_much_is_not_written(chats, change, says):
    with pytest.raises(ValueError, match=says):
        chats.ask({**ASK, **change})
    assert chats.look() == [] and not chats.root.exists()


def test_from_the_request_to_the_signature(chats):
    chats.ask(ASK)
    one, = chats.look()
    assert (one.name, one.request, one.permit) == ("My chat", ASK, None) and chats.permits() == {}
    signed, (permit,) = allow(chats, [ASK])
    assert signed.text == "My chat may delete inside C:\\Work\\Demo and stop demo-app, until 2026-05-27 12:00" and chats.hello.asked.count("sign") == 1
    one, = chats.look()
    assert one.request is None and one.permit == permit and (permit.since, permit.until) == (NOON, NOON + timedelta(days=7)) and chats.permits() == {"My chat": [permit]}


def test_only_programs_or_only_folders_can_be_asked_for_and_as_many_as_twenty(chats):
    signed, _permits = allowed(chats, delete=[], programs=[f"demo-app-{n}" for n in range(20)], why="x" * 300)
    assert signed.text.startswith("My chat may stop demo-app-0, demo-app-1") and "delete" not in signed.text
    assert cp.covered(WHO + "Stop-Process -Name demo-app-3", NOON, chats.permits(), load_needs()) and not cp.covered(WHO + "Remove-Item C:\\Work\\Demo\\x -Recurse", NOON, chats.permits(), load_needs())
    signed, _permits = allowed(chats, programs=[])
    assert signed.text.startswith("My chat may delete inside C:\\Work\\Demo, until")


def test_what_is_signed_is_what_was_shown(chats):
    chats.ask(ASK)
    chats.ask({**ASK, "delete": ["C:\\Work\\Other"]})                               # after the question was shown
    with pytest.raises(BookError, match="something else now"):
        allow(chats, [ASK])
    with pytest.raises(BookError):
        allow(chats, [])
    chats.hello.no["sign"] = __import__("own_signature.hello", fromlist=["HelloError"]).HelloError("You said no", "UserCanceled")
    with pytest.raises(BookError, match="You said no"):
        allow(chats, [{**ASK, "delete": ["C:\\Work\\Other"]}])
    assert chats.permits() == {}


@pytest.mark.parametrize("change", [{"delete": ["C:\\Work"]}, {"until": "2099-01-01T00:00:00+00:00"}, {"programs": ["everydayai-shield"]}, {"name": "Another chat"}])
def test_a_permission_that_is_changed_later_does_not_count(chats, change):
    allowed(chats)
    path = chats.book.folder / "signatures.jsonl"
    row = json.loads(path.read_text(encoding="utf-8"))
    said = json.loads(row["said"])
    said["data"]["My chat"].update(change)
    path.write_text(json.dumps({**row, "said": json.dumps(said)}), encoding="utf-8")
    assert chats.permits() == {} and chats.look() == [] and chats.book.check()[1] == ["line 1 is not what you signed"]


def test_a_permission_that_somebody_only_wrote_does_not_count(chats):
    allowed(chats)
    made = {**chats.book.parts_of(cp.KIND)[0][1].data["My chat"], "name": "Another chat"}
    chats.root.mkdir(exist_ok=True)
    (chats.root / f"{cp._file('Another chat')}.{cp.digest(cp.plain(made))[:8]}.permit.json").write_text(json.dumps(made))
    assert [f.name for f in chats.look()] == ["My chat"]


# ---- signed before December 25, 2026: the book held only the SHA-256, and the permission stood in a file

@pytest.fixture
def older(chats):
    data = {**ASK, "since": NOON.isoformat(), "until": (NOON + timedelta(days=7)).isoformat()}
    chats.book.sign(cp.KIND, "older", things={"My chat": cp.digest(cp.plain(data))})
    chats.root.mkdir()
    chats.file = chats.root / f"{cp._file('My chat')}.{cp.digest(cp.plain(data))[:8]}.permit.json"
    chats.file.write_text(json.dumps(data), encoding="utf-8")
    return chats


def test_an_older_permission_still_counts_and_can_be_taken_back(older):
    assert older.permits()["My chat"][0].delete == ("C:\\Work\\Demo",)
    older.now += timedelta(minutes=5)
    assert older.end("My chat") and cp.active(older.permits(), "My chat", older.now + timedelta(minutes=1)) is None


def test_an_older_permission_that_was_taken_back_is_ended_and_not_changed(older):
    """Seen on a real PC on 12-25: the card said that the owner's own signature was not as he left it."""
    older.file.with_name(older.file.name.replace(".permit.json", ".ended")).write_text((NOON + timedelta(hours=2)).isoformat())
    one, = older.look()
    assert one.problem == "" and one.permit.until == NOON + timedelta(hours=2)
    assert cp.active(older.permits(), "My chat", NOON + timedelta(hours=1)) and cp.active(older.permits(), "My chat", NOON + timedelta(hours=3)) is None     # what ran before stays covered


def test_an_older_permission_that_was_taken_back_and_whose_file_is_gone(older):
    older.now += timedelta(minutes=5)
    older.end("My chat")
    older.file.unlink()
    assert older.permits() == {} and older.look()[0].permit is None and not older.end("My chat")


def test_an_older_permission_that_was_taken_back_or_changed_or_lost_does_not_count(older):
    mark = older.file.with_name(older.file.name.replace(".permit.json", ".ended"))
    mark.write_text("?")
    assert cp.active(older.permits(), "My chat", NOON) is None and older.look()[0].problem == ""          # ended, and nobody can say when
    mark.unlink()
    text = older.file.read_text()
    for wrong in (text.replace("Demo", "Demi"), "{", ""):
        older.file.write_text(wrong)
        one, = older.look()
        assert one.permit is None and "is not as you signed it any more" in one.problem and older.permits() == {}
    older.file.unlink()
    assert "signed on 2026-05-20 12:00" in older.look()[0].problem
    allowed(older)
    assert older.look()[0].problem == "" and older.look()[0].permit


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
    assert chats.end("My chat") and not chats.end("Nobody") and chats.hello.asked.count("sign") == pins
    run = lambda minutes: cp.covered(WHO + "Remove-Item C:\\Work\\Demo\\x -Recurse", NOON + timedelta(minutes=minutes), chats.permits(), load_needs())          # noqa: E731
    assert run(5) and not run(11)
    chats.now += timedelta(minutes=1)
    assert not chats.end("My chat")                                               # it has ended already
    allowed(chats)                                                                # the chat asks again, and you sign again
    assert run(20) and not run(10.5)


def test_only_the_chat_that_you_name_loses_its_permission(chats):
    allowed(chats)
    allowed(chats, name="Another chat")
    chats.now += timedelta(minutes=1)
    assert chats.end("My chat") and cp.active(chats.permits(), "My chat", chats.now + timedelta(minutes=1)) is None and cp.active(chats.permits(), "Another chat", chats.now + timedelta(minutes=1))


def test_the_name_can_be_handed_in(chats):
    allowed(chats)
    run = lambda command, who="": cp.covered(command, NOON, chats.permits(), load_needs(), who)          # noqa: E731
    text = "Remove-Item C:\\Work\\Demo\\x -Recurse"
    assert run(text, "My chat") and not run(text) and not run(WHO + text, "Another chat")


def test_the_place_is_next_to_the_book_of_signatures():
    chats = cp.Chats()
    assert chats.root == cp.default_root() and chats.book.folder == chats.root.parent / "signatures"


def test_the_question_is_gone_after_the_answer_and_a_file_that_stays_does_no_harm(chats, monkeypatch):
    chats.ask(ASK)
    monkeypatch.setattr(cp.Path, "unlink", lambda *a, **k: (_ for _ in ()).throw(PermissionError()))
    allow(chats, [ASK])
    one, = chats.look()
    assert one.request == ASK and one.permit and chats.permits()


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
    for missing in (["--name", "My chat"], ["--why", "x"]):
        with pytest.raises(SystemExit):
            cp.main([*missing, "--program", "demo-app"], chats)


def test_an_odd_file_is_named_and_stops_nothing(chats):
    chats.ask(ASK)
    (chats.root / "odd.request.json").write_text("[")
    (chats.root / "other.request.json").write_text(json.dumps(ASK))
    assert sorted((f.problem, f.request is None) for f in chats.look()) == [("", False), ("its file has another name", True), ("its request cannot be read", True)]
