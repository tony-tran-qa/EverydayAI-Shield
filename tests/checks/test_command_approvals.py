"""Commands of an AI tool against the approvals log. Made-up logs in a temporary folder; nothing here reads this PC's own records."""
import hashlib
import json
from datetime import datetime, timedelta

import pytest

import approvals
import chat_permits
import review
from own_signature import book as bk
from process_utils import start_looking
from tests.support import signing_stand_in as hand
from tests.support import load_check
from tests.support.signing import ask, press

ck = load_check("command_approvals")
NOON = datetime(2026, 5, 20, 12).astimezone()
WHO = "# who: My chat | why: tidy up\n"
DELETE = "Remove-Item C:\\Work\\old -Recurse"


@pytest.fixture
def pc(tmp_path, monkeypatch):
    class Pc:
        now, folder, n = NOON, tmp_path / "log", 0

        def ran(self, text, at=0.0, source="ps7", actor="claude dsk", pid=0, **more):
            """`at`: minutes after noon."""
            self.n += 1
            when = NOON + timedelta(minutes=at)
            row = {"record_id": f"r{self.n}", "ts": when.isoformat(), "source": source, "tool_type": "x", "actor": actor, "parent": "", "command": text,
                   "command_sha1": hashlib.sha1(text.encode()).hexdigest(), "truncated": 0, "pid": pid or 1000 + self.n, **more}
            self.folder.mkdir(exist_ok=True)
            with open(self.folder / f"ai-activity-{when:%Y-%m-%d}.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps(row) + "\n")

        def yes(self, covers, at=0.0, hours=1.0, **more):
            self.now, back = NOON + timedelta(minutes=at), self.now
            number = self.log.give("do it", covers, "here", hours, **more)["id"]
            self.now = back
            return number

        def run(self, at=60.0, **more):
            self.now = NOON + timedelta(minutes=at)
            self.missed = start_looking()
            return ck.run({"checks": {"command_approvals": {"activity_dir": str(self.folder), **more}}})

        def collected(self, at=60.0, **sources):
            """What EverydayAI-Handler writes down at a collection. `sources`: {"ps7": (status, note)}"""
            when = (NOON + timedelta(minutes=at)).isoformat()
            self.folder.mkdir(exist_ok=True)
            (self.folder / "state.json").write_text(json.dumps({"chain_check": {}, **{s: {"last_run": when, "status": x[0], "note": x[1]} for s, x in {"ps7": ("ok", ""), "ps5": ("ok", ""), **sources}.items()}}), encoding="utf-8")

        def items(self):
            return ck.review_items({"checks": {"ai_activity_chain": {"activity_dir": str(self.folder)}}})
    box = Pc()
    box.log = approvals.ApprovalLog(tmp_path / "home" / "approvals", clock=lambda: box.now)
    monkeypatch.setattr(ck, "_now", lambda: box.now)
    monkeypatch.setattr(ck, "_log", lambda: box.log)
    monkeypatch.setattr(ck, "KNOWN", tmp_path / "history" / "known.json")
    monkeypatch.setattr(ck, "SINCE", tmp_path / "history" / "since.json")
    monkeypatch.setattr(ck, "USE", tmp_path / "history" / "use.json")
    monkeypatch.setattr(ck.own_files, "watching", lambda: 1)
    monkeypatch.setattr(ck, "_cache", {})
    monkeypatch.setattr(ck, "_late", {})
    box.awake = 5000.0
    monkeypatch.setattr(ck.desktop_state, "awake", lambda: box.awake)
    box.hello = hand.StandIn()
    monkeypatch.setattr(bk.win, "SHARED", box.hello)                             # one Windows for every book, as in the program
    box.chats = chat_permits.Chats(tmp_path / "home" / "chats", bk.Book(tmp_path / "home" / "signatures", box.hello, clock=lambda: box.now), clock=lambda: box.now)
    monkeypatch.setattr(ck, "_chats", lambda: box.chats)
    ck._since(NOON - timedelta(days=9))
    return box


def test_no_log_is_a_skip(pc):
    assert pc.run().status == "SKIP"
    pc.folder.mkdir()
    assert pc.run().status == "SKIP" and ck.run({}).status == "SKIP"


def test_nothing_needed_one(pc):
    pc.ran(WHO + "Get-Date"), pc.ran("Get-Item x")
    r = pc.run()
    assert (r.status, r.severity, r.message) == ("PASS", "MEDIUM", "No command of an AI tool needed your approval")
    assert r.details == ["2 command(s) of AI tools on this PC in the last 24 hours, since 2026-05-11 12:00 at the earliest", "who gave them, in their own words: My chat (1), not said (1)",
                         "Work in a vendor's cloud leaves no record on this PC and is not counted."]


def test_a_command_with_a_valid_number_is_in_order(pc):
    n = pc.yes(["delete"])
    pc.ran(f"# approval {n}\n{WHO}{DELETE}", 5)
    r = pc.run()
    assert (r.status, r.message) == ("PASS", "Every command that needed your approval has one") and "1 needed your approval; 1 have a valid one (1 reported)" in r.details


@pytest.mark.parametrize("line, why", [("", "no approval number"), ("# approval A-0009\n", "unknown number"), ("# approval A-0001\n", "expired")])
def test_a_command_without_a_valid_one_is_named_and_its_text_is_not_shown(pc, line, why):
    pc.yes(["delete"], hours=0.05)
    pc.ran(line + WHO + DELETE, 5)
    r = pc.run()
    assert (r.status, r.message) == ("WARN", "1 command(s) of an AI tool needed your approval and have none")
    assert r.details[0] == f"[~] 2026-05-20 12:05 Delete a whole folder: {why}. It says it is from My chat" and "Work\\old" not in repr(r) and "tidy up" not in repr(r)
    item, = pc.items()
    assert item.text == line + WHO + DELETE and item.title == f"Delete a whole folder: {why}" and dict(item.facts)["Who, by its own word"] == "My chat"


def test_an_approval_for_something_else_does_not_count(pc):
    n = pc.yes(["push"])
    pc.ran(f"# approval {n}\n{DELETE}\ngit push", 5)
    r = pc.run()
    assert r.details[0] == "[~] 2026-05-20 12:05 Delete a whole folder, Publish to a remote repository: does not cover: Delete a whole folder. It does not say who gave it"


def test_what_you_know_about_is_not_shown_again_and_the_next_one_is(pc):
    pc.ran(DELETE, 5)
    pc.run()
    item, = pc.items()
    with pytest.raises(review.ReviewError):
        ck.review_accept({}, item, " ")
    assert ck.review_accept({}, item, "my own clean-up")
    r = pc.run()
    assert r.status == "PASS" and "1 without one, and you know about it" in r.details and pc.items() == []
    pc.ran(DELETE, 15)
    assert pc.run().status == "WARN" and len(pc.items()) == 1


def test_the_records_of_one_process_are_one_command(pc):
    n = pc.yes(["delete"])
    pc.ran(f"pwsh -Command {DELETE}", 5, "proc", pid=7), pc.ran(f"# approval {n}\n{WHO}{DELETE}", 5.1, pid=7), pc.ran(f"pwsh -Command {DELETE}", 5.2, "sysmon", pid=7)
    r = pc.run()
    assert r.status == "PASS" and r.details[0].startswith("1 command(s)") and "My chat (1)" in r.details[1]
    pc.ran("git push", 20, "proc", pid=8), pc.ran("Get-Date", 20.1, pid=8)
    assert pc.run().details[0].startswith("[~] 2026-05-20 12:20 Publish")
    pc.ran(DELETE, 30, pid=7)                                                                      # the number of the process is used again later
    assert pc.run().details[1].startswith("[~] 2026-05-20 12:30")


def test_the_same_text_at_once_is_one_command_also_without_a_process_number(pc):
    pc.ran(DELETE, 5, pid=None), pc.ran(DELETE, 10, "proc", pid=None)
    assert pc.run().message.startswith("1 ")
    pc.ran(DELETE, 10.1, pid=None)
    assert pc.run().message.startswith("2 ")


def test_only_what_an_ai_tool_did_on_this_pc_counts(pc):
    pc.ran(DELETE, actor="unknown"), pc.ran(DELETE, actor=""), pc.ran(DELETE, source="reported", actor="claude-cld"), pc.ran(DELETE, source="mcpstate")
    r = pc.run()
    assert r.status == "PASS" and r.details[0].startswith("0 command(s)") and len(r.details) == 2


def test_only_the_last_hours_and_nothing_from_before_the_first_look(pc):
    pc.ran(DELETE, 0)
    assert pc.run(24 * 60).status == "WARN" and pc.run(24 * 60 + 1).status == "PASS" and pc.run(90, hours=1).status == "PASS"
    ck.SINCE.write_text("{", encoding="utf-8")
    r = pc.run(1)
    assert r.status == "PASS" and "since 2026-05-20 12:01 at the earliest" in r.details[0]
    pc.ran(DELETE + " -Force", 1)
    assert pc.run(5).message.startswith("1 ")


def test_an_approval_that_was_signed_is_named_as_such(pc, monkeypatch):
    n = pc.yes(["delete"])
    book = bk.Book(pc.log.folder.parent / "signatures", hand.StandIn())
    book.new_key()
    import signed_approvals
    monkeypatch.setattr(bk.win, "SHARED", book.windows)                                             # the same Windows for the card
    signed_approvals.sign(pc.log, book, signed_approvals.digests(pc.log.rows()))
    pc.ran(f"# approval {n}\n{DELETE}", 5)
    assert "1 needed your approval; 1 have a valid one (1 signed)" in pc.run().details


def test_a_changed_approvals_log_proves_nothing(pc):
    n = pc.yes(["delete"])
    pc.ran(f"# approval {n}\n{DELETE}", 5)
    pc.log.path.write_bytes(pc.log.path.read_bytes().replace(b"do it", b"do all"))
    r = pc.run()
    assert r.status == "ERROR" and r.details[0].startswith("the approvals log: ") and len(pc.items()) == 1


def test_what_cannot_be_read_is_an_error(pc, monkeypatch):
    pc.ran(DELETE)
    ck.KNOWN.write_text("[", encoding="utf-8")
    assert pc.run().status == "ERROR"
    ck.KNOWN.unlink()
    with monkeypatch.context() as m:
        m.setattr(ck, "_cache", {})
        m.setattr(ck, "DayFileSource", lambda *a, **k: type("S", (), {"problem": "day.jsonl not readable: X", "records": lambda self: []})())
        assert pc.run().details == ["day.jsonl not readable: X"] and ck._cache == {}
    monkeypatch.setattr(ck, "_rows", lambda folder: ([], "day.jsonl not readable: PermissionError"))
    r = pc.run()
    assert r.status == "ERROR" and "PermissionError" in r.details[0]

    def no(_f):
        raise OSError
    monkeypatch.setattr(ck, "_rows", no)
    assert pc.run().status == "ERROR"
    with pytest.raises(review.ReviewError):
        pc.items()


def test_the_log_is_read_again_only_when_it_changed(pc, monkeypatch):
    pc.ran(DELETE)
    pc.run()
    real, asked = ck.DayFileSource, []
    monkeypatch.setattr(ck, "DayFileSource", lambda *a, **k: asked.append(1) or real(*a, **k))
    assert pc.run().status == "WARN" and asked == []
    pc.ran(DELETE, 20)
    assert pc.run().message.startswith("2 ") and asked == [1]


def test_a_long_list_is_cut(pc):
    for n in range(14):
        pc.ran(DELETE + f" -x{n}", n)
        if n == 11:
            assert not any("more" in d for d in pc.run().details)
    r = pc.run()
    assert sum(d.startswith("[~]") for d in r.details) == 12 and "... and 2 more" in r.details and len(pc.items()) == 14


def test_the_days_before_and_after_midnight_are_both_read(pc):
    pc.ran(DELETE, 0), pc.ran(DELETE, 13 * 60), pc.ran(DELETE, -24 * 60)
    assert pc.run(14 * 60).message.startswith("2 ")
    pc.ran(DELETE, 60)                                                                             # collected late, into the older file
    assert pc.run(14 * 60).message.startswith("3 ")


# ---- what you signed for a chat

ASK = {"name": "My chat", "delete": ["C:\\Work\\Demo"], "programs": ["demo-app"], "days": 7, "why": "builds the demo"}
INSIDE, OUTSIDE = WHO + "Remove-Item C:\\Work\\Demo\\x -Recurse", WHO + DELETE


def test_a_chat_that_asks_is_shown_and_nothing_is_allowed_yet(pc):
    pc.ran(WHO + "Get-Date")
    pc.chats.ask(ASK)
    r = pc.run()
    assert r.status == "WARN" and r.message == "A chat asks what it may do without asking each time" and "Sign what a chat may do" in r.remediation
    assert r.details[0] == "[~] My chat would like to delete inside C:\\Work\\Demo and stop demo-app, for 7 day(s). It says why: builds the demo"
    pc.ran(INSIDE, 1)
    r = pc.run()
    assert r.message.startswith("1 command(s)") and any("My chat would like" in d for d in r.details) and "Sign what a chat may do" in r.remediation


def test_after_the_signature_such_a_command_is_quiet_and_every_other_one_is_not(pc):
    pc.chats.book.new_key()
    pc.ran(INSIDE), pc.ran(OUTSIDE, 1), pc.ran(INSIDE.replace("My chat", "Other"), 2)
    pc.chats.ask(ASK)
    pc.now = NOON + timedelta(minutes=30)
    (name, question), = ask(ck, {"checks": {"command_approvals": {"activity_dir": str(pc.folder)}}})
    assert name == "My chat" and "Of its 2 command(s) that wait on this card now, 1 would have been inside" in question and "delete things inside  C:\\Work\\Demo" in question and "stop the program  demo-app" in question
    ok, lines = press(ck, {"checks": {"command_approvals": {"activity_dir": str(pc.folder)}}}, [name])
    assert ok and lines[0].startswith("S-0001: My chat may delete inside") and lines[1] == "1 command(s) from before are marked as known." and [f.request for f in pc.chats.look()] == [None]
    pc.ran(INSIDE, 40), pc.ran(WHO + "Stop-Process -Name demo-app", 41), pc.ran(OUTSIDE + " ", 42), pc.ran(INSIDE + " # approval A-0099", 43)
    r = pc.run()
    assert r.message.startswith("4 command(s)") and "7 needed your approval; 2 have a valid one (2 inside what you signed for this chat)" in r.details and "1 without one, and you know about it" in r.details
    assert "My chat may delete inside C:\\Work\\Demo and stop demo-app, until 2026-05-27 12:30" in r.details
    r = pc.run(at=60 * 24 * 7 + 31)
    assert any(d.endswith("but that has ended") for d in r.details)


def signed(pc):
    pc.chats.book.new_key()
    pc.chats.ask(ASK)
    pc.chats.book.sign_together([pc.chats.part([ASK])])
    pc.chats.answered([ASK])


def test_it_is_on_unless_you_switch_it_off(pc):
    signed(pc)
    pc.ran(INSIDE, 1)
    assert pc.run().status == "PASS"
    assert not any("switched off" in d for d in pc.run().details)
    r = pc.run(recognize_signed_chats=False)
    assert r.message.startswith("1 command(s)") and "What you signed for chats is switched off now (recognize_signed_chats): it does not count" in r.details


def test_you_can_take_it_back_on_the_card(pc):
    signed(pc)
    pc.ran(INSIDE, 1)
    pc.now = NOON + timedelta(minutes=5)
    (key, text), = ck.in_force({})
    assert key == "My chat" and text.startswith("My chat may delete inside C:\\Work\\Demo and stop demo-app, until 2026-05-27 12:00.") and "builds the demo" in text
    assert ck.take_back({}, key) == "My chat: its permission has ended."
    pc.now += timedelta(seconds=1)
    assert ck.take_back({}, key) == "There was nothing to end." and ck.in_force({}) == [] == ask(ck, {})
    assert pc.run(at=6).status == "PASS"                                         # what ran before stays covered
    pc.ran(INSIDE, 7)
    r = pc.run()
    assert r.message.startswith("1 command(s)") and any(d.endswith("but that has ended") for d in r.details)


def test_a_command_that_was_stored_cut_short_is_not_covered(pc):
    signed(pc)
    pc.ran(INSIDE, 1, truncated=1)
    assert pc.run().message.startswith("1 command(s)")


def test_a_permission_that_is_not_as_it_was_signed_is_told(pc):
    pc.chats.book.new_key()
    pc.chats.book.sign(chat_permits.KIND, "from before, and its file is gone", things={"My chat": "a" * 64})
    pc.ran(WHO + "Get-Date")
    r = pc.run()
    assert r.status == "WARN" and r.message == "What you signed for a chat does not count" and r.details[0] == "[~] My chat: the permission that you signed on 2026-05-20 12:00 is not as you signed it any more, so it does not count"


def test_only_what_counts_now_can_be_taken_back(pc):
    pc.chats.ask(ASK)
    assert ck.in_force({}) == [] and not any("switched off" in d for d in (pc.ran("Get-Date"), pc.run(recognize_signed_chats=False))[1].details)
    signed(pc)
    pc.now += timedelta(days=7)
    assert ck.in_force({}) == []                                                   # it ended this minute


# ---- a question that is answered in Shield

QUESTION = {"who": "My chat", "covers": ["delete"], "scope": "the old folder", "why": "it is not used any more", "hours": 1.0, "uses": 1, "command": DELETE}


@pytest.fixture
def asks(pc, monkeypatch, tmp_path):
    monkeypatch.setattr(ck.questions, "default_root", lambda env=None: tmp_path / "home" / "questions")
    monkeypatch.setattr(ck, "_questions", lambda: ck.questions.Questions(log=pc.log, clock=lambda: pc.now))
    monkeypatch.setattr(bk.win, "SHARED", pc.hello)
    pc.chats.book.new_key()
    pc.ran("Get-Date")
    pc.now = NOON + timedelta(minutes=1)
    pc.one = ck._questions().ask(**QUESTION)
    return pc


def test_a_question_waits_on_the_card_and_your_yes_is_signed_and_counts_for_that_command(asks):
    pc = asks
    r = pc.run(at=2)
    assert r.status == "WARN" and r.message == "A chat asks for your yes" and r.details[0] == "[~] My chat asks for your yes: Delete a whole folder; for the old folder. It says why: it is not used any more" and ck.waiting() == 1
    pc.chats.ask(ASK)
    found = ask(ck, {"checks": {"command_approvals": {"activity_dir": str(pc.folder)}}})
    assert [k for k, _t in found] == ["question " + pc.one, "My chat"] and DELETE in found[0][1]
    ok, lines = press(ck, {"checks": {"command_approvals": {"activity_dir": str(pc.folder)}}}, [k for k, _t in found])
    assert ok and lines[0].startswith("S-0001: Yes to: My chat may: Delete a whole folder") and lines[1].startswith("S-0001: My chat may delete inside") and "A-0001: My chat may go on. It is in the approvals log, signed." in lines
    pc.ran(f"{WHO}# approval A-0001\n{DELETE}", 3), pc.ran(f"{WHO}# approval A-0001\nRemove-Item C:\\Work\\new -Recurse", 4)
    r = pc.run(at=5)
    assert r.message.startswith("1 command(s)") and "not the command that you were shown" in r.details[0] and any("(1 signed)" in d for d in r.details) and ck.waiting() == 0


def test_a_no_to_a_question(asks):
    ask(ck, {})
    assert ck.refuse({}, "question " + asks.one) == "My chat gets a no. It is in the approvals log." and asks.log.rows()[-1]["decision"] == "denied" and asks.run(at=2).status == "PASS"


def test_a_question_alone_can_be_signed(asks):
    (key, _text), = ask(ck, {})
    ok, lines = press(ck, {}, [key])
    assert ok and len(asks.chats.book.look().signed) == 1 and lines[1].startswith("A-0001")


def test_the_questions_of_this_user_are_looked_at():
    assert ck.questions.default_root() == ck.questions.Questions().root


def test_a_no_takes_the_question_away(pc):
    pc.ran("Get-Date")
    pc.chats.ask(ASK)
    pc.run()
    assert ck.waiting() == 1 and "The chat can ask again" in ck.refuse({}, "My chat")
    assert pc.run().status == "PASS" and ck.waiting() == 0 and pc.chats.look() == []
    ck.refuse({}, "Nobody")
    pc.chats.ask(ASK)
    assert pc.run().status == "WARN"


def test_without_a_request_or_a_signature_the_button_does_nothing(pc):
    pc.ran(INSIDE)
    config = {"checks": {"command_approvals": {"activity_dir": str(pc.folder)}}}
    assert ask(ck, config) == [] and press(ck, config, ["My chat"])[0] is False
    pc.chats.ask(ASK)
    ask(ck, config)
    ok, lines = press(ck, config, ["My chat"])
    assert not ok and "Own Signature first" in lines[0]


def uses(pc):
    return json.loads(ck.USE.read_text())


def test_what_each_approval_was_used_for_is_kept_for_the_evidence_tab(pc):
    good, other, never = pc.yes(["delete"], hours=2), pc.yes(["push"], hours=2), pc.yes(["push"], hours=2)
    pc.ran(f"{DELETE} # approval {good}", 1), pc.ran(f"{DELETE}  # approval {good}", 9), pc.ran(f"{DELETE}   # approval {other}", 12)
    pc.run()
    use = uses(pc)
    assert [(datetime.fromisoformat(w), s, k) for w, _key, s, k in use[good]] == [(NOON + timedelta(minutes=m), "", False) for m in (1, 9)] and use[never] == []
    (when, key, state, known), = use[other]
    assert (datetime.fromisoformat(when), state, known) == (NOON + timedelta(minutes=12), "does not cover: Delete a whole folder", False) and key == pc.items()[0].key and DELETE not in ck.USE.read_text()
    before = ck.USE.stat().st_mtime_ns
    pc.run()
    assert ck.USE.stat().st_mtime_ns == before
    pc.run(at=60 * 30)                                                            # the commands are older than a day now
    assert uses(pc) == use


def test_a_use_that_does_not_fit_stays_until_you_know_about_it_also_when_it_is_older_than_a_day(pc):
    n = pc.yes(["push"], hours=24)
    pc.ran(f"{DELETE} # approval {n}", 1), pc.ran(f"git push # approval {n}", 23 * 60)
    pc.run(at=23 * 60 + 1)
    pc.run(at=24 * 60 + 30)                                                       # the first one is not in the hours looked at any more, the second one is
    assert [(s[:14], k) for _w, _key, s, k in uses(pc)[n]] == [("does not cover", False), ("", False)]
    from evidence_view import Entry, Use, settle
    assert settle(Entry(n, "", "", "", "", "", "", "", use=Use("", "x", (uses(pc)[n][0][1],))), ck.KNOWN)
    pc.run(at=24 * 60 + 31)
    assert [k for _w, _key, _s, k in uses(pc)[n]] == [True, False]
    ck.KNOWN.unlink()                                                             # that list forgets its oldest lines one day: what was settled stays settled
    pc.run(at=24 * 60 + 32)
    assert [k for _w, _key, _s, k in uses(pc)[n]] == [True, False]


def test_after_check_and_accept_the_use_is_known(pc):
    n = pc.yes(["push"], hours=2)
    pc.ran(f"{DELETE} # approval {n}", 1)
    pc.run()
    assert ck.review_accept({}, pc.items()[0], "it was me") and pc.run().status == "PASS" and [k for _w, _key, _s, k in uses(pc)[n]] == [True]


def test_the_list_of_uses_from_before_is_taken_over(pc):
    n, m = pc.yes(["push"], hours=2), pc.yes(["push"], hours=2)
    pc.ran("Get-Date")
    ck.USE.write_text(json.dumps({n: {"used": 2, "last": "2026-05-18 09:00", "wrong": ["does not cover this"]}, m: {"used": 0, "last": "", "wrong": []}, "A-0099": {"used": 1, "last": "2026-05-18 09:00", "wrong": []}}))
    pc.run()
    assert uses(pc) == {n: [["2026-05-18 09:00", f"{n}|0", "does not cover this", False], ["2026-05-18 09:00", f"{n}|1", "", False]], m: []}


def test_only_the_newest_uses_are_kept(pc, monkeypatch):
    monkeypatch.setattr(ck, "USES", 2), monkeypatch.setattr(ck, "USED_FOR", 1)
    old, n = pc.yes(["delete"], hours=2), pc.yes(["delete"], hours=2)
    for minute in range(3):
        pc.ran(f"{DELETE} -x{minute} # approval {n}, {old}", minute)
    pc.run()
    assert [datetime.fromisoformat(w) for w, *_r in uses(pc)[n]] == [NOON + timedelta(minutes=m) for m in (1, 2)] and list(uses(pc)) == [n]


# ---- what could not be seen is said

def test_a_complete_log_is_said_with_its_time(pc):
    pc.ran("Get-Date"), pc.collected(50)
    r = pc.run()
    assert pc.missed == [] and "The log was collected last at 2026-05-20 12:50" in r.details


def test_a_log_that_stands_still_while_the_pc_is_awake_is_not_fully_checked(pc):
    pc.ran("Get-Date"), pc.collected(0)
    assert pc.run(at=120).status == "PASS" and pc.missed == []
    pc.run(at=121)
    assert pc.missed == []                                                        # the PC may have slept: a collection gets the time to come
    pc.awake += ck.PATIENCE - 1
    pc.run(at=160)
    assert pc.missed == []
    pc.awake += 1
    pc.run(at=161)
    assert pc.missed == ["the commands since 2026-05-20 12:00: EverydayAI-Handler has not collected them"]
    pc.collected(162)
    pc.run(at=163)
    assert pc.missed == [] and ck._late == {}
    pc.collected(20)                                                              # late again: the waiting starts anew
    pc.run(at=163)
    assert pc.missed == []


def test_a_source_that_could_not_be_read_is_named(pc):
    pc.ran("Get-Date"), pc.collected(50, ps7=("error", "x"), ps5=("needs admin", ""), sysmon=("not installed", ""), proc=("error", ""))
    pc.run()
    assert pc.missed == [f"the log of {x}: EverydayAI-Handler could not read it" for x in ("PowerShell 7", "Windows PowerShell", "the programs that were started (Windows)")]
    pc.collected(50, ps7=("ok", "some entries were overwritten before they were read"), sysmon=("ok", "the log had been cleared"), proc=("needs admin", ""))
    pc.run()
    assert pc.missed == ["a part of the log of PowerShell 7: it was overwritten before EverydayAI-Handler read it", "a part of the log of the programs that were started (Sysmon): it was cleared"]


@pytest.mark.parametrize("text", [None, "{", "[]", "{}", '{"ps7": 5}', '{"ps7": {"last_run": "odd"}}', '{"ps7": {}}'])
def test_when_the_handler_says_nothing_about_its_collections(pc, text):
    pc.ran("Get-Date")
    if text is not None:
        (pc.folder / "state.json").write_text(text)
    r = pc.run()
    assert pc.missed == ["whether the log is complete: what EverydayAI-Handler writes down about each collection cannot be read"] and not any("collected last" in d for d in r.details)
    assert text is None or (pc.folder / "state.json").read_text() == text        # it is not Shield's file


def test_commands_of_which_only_the_beginning_was_kept_are_counted(pc):
    pc.collected()
    pc.ran("Get-Date; " + "x" * 50, 1, truncated=1), pc.ran("Get-Item y", 2, truncated=1, pid=7), pc.ran("Get-Item yy", 2, source="proc", pid=7), pc.ran("Get-Date")
    r = pc.run()
    assert r.status == "PASS" and pc.missed == ["the end of 1 long command(s): EverydayAI-Handler keeps only the beginning"]


def test_lines_that_cannot_be_read_and_a_log_that_is_too_long_are_said(pc, monkeypatch):
    pc.collected()
    pc.ran("Get-Date"), pc.ran("x", location="y" * 50)
    pc.run()
    assert pc.missed == ["1 line(s) of the log that cannot be read"]
    monkeypatch.setattr(ck, "_cache", {})
    monkeypatch.setattr(ck, "DayFileSource", lambda folder, max_files: type("S", (), {"problem": "", "capped": True, "quarantined": [], "records": lambda self: []})())
    pc.run()
    assert pc.missed == ["the oldest part of the last two days: the log is too long"]


def test_a_scan_on_the_command_line_leaves_the_file_of_the_running_window_alone(pc, monkeypatch):
    """It did write there on 12-25, and the card Own Files was red: changed, and not by Shield."""
    pc.ran("git push # approval " + pc.yes(["push"]), 1)
    monkeypatch.setattr(ck.own_files, "watching", lambda: 0)
    pc.run()
    assert not ck.USE.exists()
    monkeypatch.setattr(ck.own_files, "watching", lambda: 1)
    pc.run()
    assert ck.USE.exists()
