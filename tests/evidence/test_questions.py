"""Asked and answered in Shield: the owner signs exactly the question, and the approval says that and not more."""
import json
from datetime import datetime, timedelta

import pytest

import approvals
import signed_approvals
import state_file
from ai_evidence import ask, linking, questions
from own_signature import book as bk
from tests.support import signing_stand_in as hand

NOON = datetime(2026, 5, 20, 12).astimezone()
ASK = {"who": "My chat", "covers": ["service"], "scope": "restart the demo", "why": "it then uses the new version", "hours": 1.0, "uses": 1, "command": "Restart-Service demo\n"}


@pytest.fixture
def pc(tmp_path):
    class Pc:
        now = NOON

        def yes(self, *ids):
            """What the window for all signatures does."""
            part = self.q.part(list(ids) or list(self.q.waiting()))
            self.book.sign_together([part])
            return self.q.answered(part)

        def states(self):
            return signed_approvals.states(self.log.rows(), self.book)
    box = Pc()
    box.log = approvals.ApprovalLog(tmp_path / "home" / "approvals", clock=lambda: box.now)
    box.hello = hand.StandIn()
    box.book = bk.Book(tmp_path / "home" / "signatures", box.hello, clock=lambda: box.now)
    box.book.new_key()
    box.q = questions.Questions(tmp_path / "home" / "questions", box.log, clock=lambda: box.now)
    return box


@pytest.mark.parametrize("change, says", [
    ({"who": " "}, "a name"), ({"who": "x" * 41}, "too long"), ({"scope": ""}, "a scope"), ({"why": "x" * 301}, "too long"), ({"command": "x" * 20_001}, "too long"), ({"covers": []}, "kinds of action"), ({"covers": ["fly"]}, "kinds of action: admin, delete"),
    ({"hours": 0}, "at most 24"), ({"hours": 25}, "at most 24"), ({"hours": True}, "at most 24"), ({"hours": "1"}, "at most 24"), ({"uses": -1}, "how many"), ({"uses": 1001}, "how many"), ({"uses": 1.0}, "how many"), ({"uses": True}, "how many")])
def test_a_question_that_is_not_in_order_is_not_asked(pc, change, says):
    with pytest.raises(ValueError, match=says):
        pc.q.ask(**{**ASK, **change})
    assert pc.q.waiting() == {} and not pc.q.root.exists()


@pytest.mark.parametrize("odd", [[], None, 1, {}, {"who": "x"}, {**ASK, "asked": "", "more": 1}, {**ASK, "asked": 1}, {**ASK, "asked": "", "why": None}, {**ASK, "asked": "", "covers": "service"}])
def test_what_is_no_question(odd):
    assert questions.wrong_with(odd) == "it cannot be read"


def test_what_is_in_order():
    assert questions.wrong_with({**ASK, "asked": ""}) == "" == questions.wrong_with({**ASK, "asked": "", "who": "x" * 40, "scope": "x" * 300, "command": "x" * 20_000, "hours": 24, "uses": 1000})


def test_a_file_that_asks_for_more_than_can_be_asked_is_not_shown(pc):
    """Any program can write in the folder, with the right name for its file too."""
    q = {**ASK, "asked": NOON.isoformat(), "hours": 1000}
    state_file.save(pc.q.root / f"{questions._id(q)}.json", json.dumps(q))
    assert pc.q.waiting() == {}


def test_from_the_question_to_a_signed_approval(pc):
    one = pc.q.ask(**ASK)
    assert list(pc.q.waiting()) == [one] and pc.q.answer(one) is None and pc.log.rows() == []
    text = questions.shown(pc.q.waiting()[one])
    assert text.startswith("My chat asks for your yes: Start, stop or change a service") and "restart the demo" in text and "exactly this command and for no other:\n\nRestart-Service demo" in text and "once within 1 hour(s)" in text
    pc.now += timedelta(minutes=2)
    row, = pc.yes()
    assert (row["id"], row["decision"], row["covers"], row["scope"], row["uses"], row["app"], row["question"]) == ("A-0001", "approved", ["service"], "restart the demo", 1, "My chat", one)
    assert row["words"] == "Yes, in Shield, to: it then uses the new version" and pc.states() == ({"A-0001": "signed"}, []) and pc.q.waiting() == {} and pc.q.answer(one)["id"] == "A-0001"
    assert pc.book.look().signed[-1].text == "Yes to: My chat may: Start, stop or change a service, a scheduled task or a program; for restart the demo; once within 1 hour(s); only the command that was shown"
    good, other = (linking.Action(pc.now, "k", ["service"], ["A-0001"], "", exact=frozenset({linking.exact(c)})) for c in ("# who: My chat | why: w\n# approval A-0001\nRestart-Service demo", "Stop-Service demo"))
    linking.resolve([other], pc.log.rows(), pc.states()[0])
    linking.resolve([good], pc.log.rows(), pc.states()[0])
    assert (good.state, good.strength, other.state) == ("", "signed", "not the command that you were shown")


def test_without_a_command_it_says_so_and_covers_all_of_the_kind(pc):
    one = pc.q.ask(**{**ASK, "command": " ", "uses": 0, "hours": 1.5})
    text = questions.shown(pc.q.waiting()[one])
    assert "did not show the command itself" in text and "as often as needed within 1.5 hour(s)" in text and questions.often({"uses": 3, "hours": 2}) == "3 times within 2 hour(s)"
    row, = pc.yes()
    assert "command" not in row and pc.states()[0] == {"A-0001": "signed"} and "only the command" not in pc.book.look().signed[-1].text


@pytest.mark.parametrize("change", [{"covers": ["service", "delete"]}, {"scope": "everything"}, {"uses": 0}, {"app": "Another chat"}, {"command": ""}, {"command": "x"}, {"expires": (NOON + timedelta(days=9)).isoformat()}, {"expires": None}, {"question": "0" * 12}])
def test_a_line_that_says_more_than_the_question_is_not_signed(pc, change):
    pc.q.ask(**ASK)
    row, = pc.yes()
    assert signed_approvals.states([row], pc.book) == ({"A-0001": "signed"}, [])
    assert signed_approvals.states([{**row, **change}], pc.book) == ({"A-0001": "changed"}, [])


def test_a_line_that_only_claims_an_answer_is_not_signed(pc):
    one = pc.q.ask(**ASK)
    q, row = pc.q.waiting()[one], {"decision": "approved", "covers": ["service"], "scope": ASK["scope"], "uses": 1, "app": "My chat", "command": linking.exact(ASK["command"]), "expires": NOON.isoformat()}
    assert questions.fits(row, q, NOON.isoformat()) and not questions.fits({**row, "decision": "denied"}, q, NOON.isoformat()) and not questions.fits(row, q, "no time")
    pc.log.give("Yes, in Shield", ["service"], "restart the demo", 1, uses=1, app="My chat", more={"question": one, "command": linking.exact(ASK["command"])})
    assert pc.states() == ({"A-0001": "changed"}, [])                                    # nobody signed anything
    action = linking.Action(pc.now, "k", ["service"], ["A-0001"], "", exact=frozenset({linking.exact(ASK["command"])}))
    linking.resolve([action], pc.log.rows(), pc.states()[0])
    assert action.state == "changed after you signed it"


def test_the_time_begins_with_the_signature(pc):
    pc.q.ask(**ASK)
    pc.now += timedelta(minutes=50)
    row, = pc.yes()
    assert datetime.fromisoformat(row["expires"]) == pc.now + timedelta(hours=1) and pc.states()[0] == {"A-0001": "signed"}


def test_a_no_needs_no_pin_and_is_written_down(pc):
    one = pc.q.ask(**ASK)
    row = pc.q.refuse(one)
    assert row["decision"] == "denied" and row["words"].startswith("No, in Shield") and pc.q.waiting() == {} and "sign" not in pc.hello.asked and pc.q.answer(one)["decision"] == "denied" and pc.states() == ({}, [])
    with pytest.raises(bk.BookError, match="does not wait any more"):
        pc.q.refuse(one)


def test_what_waits(pc):
    first = pc.q.ask(**ASK)
    pc.now += timedelta(minutes=30)
    second = pc.q.ask(**{**ASK, "scope": "another"})
    assert list(pc.q.waiting()) == [first, second]
    pc.now += timedelta(minutes=30, seconds=6)
    assert list(pc.q.waiting()) == [second]                                              # nobody answered the first one for an hour
    path = pc.q.root / f"{second}.json"
    text = path.read_text(encoding="utf-8")
    for odd in (text.replace("another", "everything"), "{", "[]", "[" * 100_000, json.dumps({**json.loads(text), "asked": "2026-05-20T12:30:00"})):
        path.write_text(odd, encoding="utf-8")
        assert pc.q.waiting() == {}                                                     # it was changed after it was asked, or cannot be read
    path.write_text(text, encoding="utf-8")
    pc.now -= timedelta(hours=2)
    assert pc.q.waiting() == {}                                                          # from the future


def test_the_names_are_told_without_reading(pc, monkeypatch):
    assert pc.q.names() == set()
    one = pc.q.ask(**ASK)
    monkeypatch.setattr(questions.Path, "read_text", lambda *a, **k: pytest.fail("read"))
    assert pc.q.names() == {one}
    monkeypatch.setattr(questions.Path, "glob", lambda *a, **k: (_ for _ in ()).throw(PermissionError()))
    assert pc.q.names() == set()


def test_one_that_does_not_wait_any_more_is_not_signed(pc):
    one = pc.q.ask(**ASK)
    pc.now += timedelta(hours=2)
    for ids in ([one], [], ["0" * 12]):
        with pytest.raises(bk.BookError, match="does not wait any more"):
            pc.q.part(ids)


def test_only_ten_are_shown_at_once(pc):
    for n in range(12):
        pc.now += timedelta(seconds=1)
        pc.q.ask(**{**ASK, "scope": str(n)})
    assert [q["scope"] for q in pc.q.waiting().values()] == [str(n) for n in range(10)]


def test_an_answer_that_cannot_be_written_is_said(pc):
    pc.q.ask(**ASK)
    pc.log.path.parent.mkdir(parents=True, exist_ok=True)
    pc.log.path.write_text("damaged\n")
    with pytest.raises(bk.BookError, match="could not be written in the approvals log"):
        pc.yes()


def test_a_question_that_cannot_be_removed_does_no_harm(pc, monkeypatch):
    pc.q.ask(**ASK)
    monkeypatch.setattr(questions.Path, "unlink", lambda *a, **k: (_ for _ in ()).throw(PermissionError()))
    part = pc.q.part(list(pc.q.waiting()))
    assert pc.q._drop(list(pc.q.waiting())[0]) is None and part


def test_the_folder_is_with_the_user():
    import importlib.util
    spec = importlib.util.spec_from_file_location("ai_evidence.questions_again", questions.__file__)
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    assert fresh.default_root({"USERPROFILE": "u"}).as_posix() == "u/EverydayAI/questions" and fresh.default_root({"HOME": "h"}).as_posix() == "h/EverydayAI/questions" and fresh.default_root({}).as_posix() == "EverydayAI/questions"


# ---- the command line of the tool that asks

ARGS = ["--who", "My chat", "--covers", "service", "--scope", "restart the demo", "--why", "it then uses the new version"]


def test_ask_and_wait_for_the_answer(pc, tmp_path, capsys):
    (tmp_path / "c.ps1").write_text("Restart-Service demo", encoding="utf-8-sig")
    looks = []

    def sleep(seconds):
        looks.append(seconds)
        if len(looks) == 3:
            pc.yes()
    assert ask.main([*ARGS, "--command-file", str(tmp_path / "c.ps1"), "--wait", "60"], pc.q, sleep) == 0
    out = capsys.readouterr().out
    assert "Nothing is allowed until he signs it" in out and "A-0001 approved, covers service" in out and "# approval A-0001" in out and looks == [ask.EVERY] * 3
    assert pc.log.rows()[0]["command"] == linking.exact("Restart-Service demo")


def test_no_answer_and_a_no(pc, capsys):
    looks = []
    assert ask.main([*ARGS, "--wait", "5"], pc.q, looks.append) == 4 and len(looks) == 3 and "No answer yet" in capsys.readouterr().out
    one, = pc.q.waiting()
    assert ask.main(["--look", one], pc.q, looks.append) == 4 and len(looks) == 3
    pc.q.refuse(one)
    assert ask.main(["--look", one], pc.q) == 3 and "said no" in capsys.readouterr().out


def test_a_question_that_cannot_be_asked(pc, capsys):
    assert ask.main([], pc.q) == 2 and "Not asked: it needs a name" in capsys.readouterr().out
    assert ask.main([*ARGS, "--command-file", "nowhere.ps1"], pc.q) == 2 and pc.q.waiting() == {}
