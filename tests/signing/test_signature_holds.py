"""A signature holds: a program that can write in every file of the owner cannot add one, take one out, or bring back what he ended. Each test does what such a program could do."""
import json
import shutil
from datetime import datetime, timedelta

import pytest

import chat_permits as cp
from own_signature import book as bk
from own_signature.lines import Part
from own_signature.rsa_check import fingerprint
from tests.support import load_check
from tests.support import signing_stand_in as hand

NOON = datetime(2026, 5, 20, 12).astimezone()
A, B = "a" * 64, "b" * 64


@pytest.fixture
def pc(tmp_path):
    box = hand.StandIn()
    box.today = NOON
    box.book = bk.Book(tmp_path / "home" / "signatures", box, clock=lambda: box.today)
    box.chats = cp.Chats(tmp_path / "home" / "chats", box.book, clock=lambda: box.today)
    box.book.new_key()
    return box


def forged(book, kind="k", which=1, **more):
    """What a program writes that has a key of its own: the key in the list, and a line behind the others that is right in every other way."""
    keys = json.loads((book.folder / bk.KEYS).read_text(encoding="utf-8"))
    keys["keys"].insert(0, {"name": bk.KEY_NAME + "0" * 16, "public": hand.public(which), "made": "2026-01-01T00:00:00+00:00"})
    (book.folder / bk.KEYS).write_text(json.dumps(keys), encoding="utf-8")
    rows = (book.folder / bk.LINES).read_bytes().splitlines() if (book.folder / bk.LINES).exists() else []
    said = json.dumps({"number": f"S-{len(rows) + 1:04}", "when": NOON.isoformat(), "kind": kind, "text": "forged", "subject": B, "key": fingerprint(hand.public(which)), "before": bk.digest(rows[-1]) if rows else "", **more})
    (book.folder / bk.LINES).write_bytes(b"".join(r + b"\n" for r in rows) + json.dumps({"said": said, "signature": hand.sign(bk.HEAD + said.encode(), which)}).encode() + b"\n")


# ---- nobody can add one

def test_a_key_that_windows_does_not_hold_signs_nothing(pc):
    one, _ = pc.book.sign("k", "mine", A)
    forged(pc.book)
    signed, wrong = pc.book.check()
    assert signed == [one] and wrong == ["line 2 (S-0002) is signed with a key that Windows does not have, so it is not yours"]
    assert pc.book.signed_for("k", B) is None and pc.book.things_for("k") == {}
    with pytest.raises(bk.BookError, match="Nothing was signed: line 2"):
        pc.book.sign("k", "more", A)


def test_as_long_as_one_line_is_wrong_no_thing_counts(pc):
    pc.book.sign("tasks", "mine", things={"task": A})
    assert pc.book.things_for("tasks") == {"task": A}
    forged(pc.book)
    assert pc.book.things_for("tasks") == {} and pc.book.parts_of("tasks") == []


def test_a_whole_book_that_somebody_else_made_counts_for_nothing(pc):
    shutil.rmtree(pc.book.folder)
    pc.book.folder.mkdir()
    (pc.book.folder / bk.KEYS).write_text('{"keys": []}', encoding="utf-8")
    forged(pc.book, "products", things={"x": A}, subject=bk.digest_of({"x": A}))
    assert pc.book.check()[0] == [] and pc.book.things_for("products") == {}


def test_the_thread_of_the_window_never_waits_for_windows(pc):
    """ask=False: what Windows said before counts. When it said nothing yet, that is told, and it is not asked."""
    pc.book.sign("tasks", "mine", things={"task": A})
    pc.restart()
    before = list(pc.asked)
    for look in (lambda: pc.book.look(ask=False), lambda: pc.book.things_for("tasks", ask=False), lambda: pc.book.parts_of("tasks", ask=False)):
        with pytest.raises(bk.NotAsked):
            look()
    assert pc.asked == before
    pc.book.look()                                                              # on another thread
    before = list(pc.asked)
    assert pc.book.things_for("tasks", ask=False) == {"task": A} and pc.book.look(ask=False).wrong == [] and pc.asked == before
    pc.held.clear()
    pc.later()
    assert pc.book.things_for("tasks", ask=False) == {"task": A}                # the page shows the last answer until the next scan
    pc.book.look()
    assert pc.book.things_for("tasks", ask=False) == {}                         # "I do not have this key" is an answer too


# ---- nobody can take one out

def cut(book, keep):
    rows = (book.folder / bk.LINES).read_bytes().splitlines()
    (book.folder / bk.LINES).write_bytes(b"".join(r + b"\n" for r in rows[:keep]))


def test_the_newest_line_cannot_be_cut_off(pc):
    for text in ("one", "two", "three"):
        pc.book.sign("k", text, A)
    cut(pc.book, 1)
    wrong = pc.book.check()[1]
    assert [w[:6] for w in wrong] == ["S-0003", "S-0002"] and all("not in the book any more" in w and "Windows' own log" in w for w in wrong) and pc.book.signed_for("k", A) is None


def test_the_whole_folder_cannot_vanish(pc):
    pc.book.sign("k", "one", A)
    shutil.rmtree(pc.book.folder)
    assert pc.book.check()[1] and "S-0001" in pc.book.check()[1][0]
    card = load_check("own_signature")
    card._book = lambda: pc.book
    result = card.run({})
    assert result.status == "FAIL" and "S-0001" in " ".join(result.details)


def test_an_older_copy_of_the_book_shows(pc, tmp_path):
    pc.book.sign("k", "one", A)
    shutil.copytree(pc.book.folder, tmp_path / "copy")
    pc.book.sign("k", "two", B)
    shutil.rmtree(pc.book.folder)
    shutil.copytree(tmp_path / "copy", pc.book.folder)
    assert "S-0002" in pc.book.check()[1][0]


# ---- what is ended stays ended

def allowed(pc, folder, days=7):
    pc.chats.ask({"name": "My chat", "delete": [folder], "programs": [], "days": days, "why": "tidy"})
    pc.book.sign_together([pc.chats.part([f.request for f in pc.chats.look() if f.request])])


def test_a_permission_that_you_ended_does_not_come_back(pc):
    allowed(pc, "C:\\Work\\Demo")
    pc.today += timedelta(minutes=5)
    assert pc.chats.end("My chat")
    for path in [*pc.chats.root.glob("*"), *pc.book.folder.glob("*")]:             # every small file that could say so; the permission itself and the book stay
        if not path.name.endswith(".permit.json") and path.name not in (bk.KEYS, bk.LINES):
            path.unlink()
    assert cp.active(pc.chats.permits(), "My chat", pc.today + timedelta(minutes=1)) is None


def test_a_wider_permission_from_before_does_not_come_back(pc):
    allowed(pc, "C:\\Work\\Demo")
    pc.today += timedelta(hours=1)
    allowed(pc, "C:\\Work\\Demo\\small")
    for path in pc.chats.root.glob("*.permit.json"):
        if "small" in path.read_text(encoding="utf-8"):
            path.unlink()
    now = cp.active(pc.chats.permits(), "My chat", pc.today + timedelta(minutes=1))
    assert now is not None and now.delete == ("C:\\Work\\Demo\\small",)


# ---- when something is wrong: go on with what is right

def lines(book):
    return (book.folder / bk.LINES).read_bytes().splitlines()


def kept(book, name=bk.LINES):
    return [p.read_bytes() for p in book.folder.glob(f"{name}.kept-*")]


def test_a_forged_line_is_put_aside_with_one_pin(pc):
    one, _ = pc.book.sign("k", "mine", A)
    forged(pc.book)
    before, pins = (pc.book.folder / bk.LINES).read_bytes(), pc.asked.count("sign")
    signed, _seconds, stay = pc.book.mend()
    assert (signed.number, signed.kind, stay) == ("S-0002", "mended", 1) and signed.text.startswith("I go on with the first 1 line(s) of this book. What was added or is missing does not count: line 2 (S-0002) is signed with a key")
    assert '"S-0002"' in pc.log.lines[0] and pc.book.check() == ([one, signed], []) and pc.asked.count("sign") == pins + 1 and kept(pc.book) == [before] and len(pc.book.keys()) == 1 and len(kept(pc.book, bk.KEYS)) == 1
    with pytest.raises(bk.BookError, match="nothing to put in order"):
        pc.book.mend()


def test_after_the_book_was_cut_the_missing_lines_do_not_count_and_are_not_missed_any_more(pc):
    for text, sha in (("one", A), ("two", B)):
        pc.book.sign("k", text, sha)
    cut(pc.book, 1)
    _signed, _seconds, stay = pc.book.mend()
    pc.restart()
    assert stay == 1 and pc.book.check()[1] == [] and pc.book.signed_for("k", A) and pc.book.signed_for("k", B) is None and len(pc.book.look().signed[-1].void) == 1


def test_after_the_folder_vanished_the_key_is_found_again_in_windows(pc):
    key = pc.book.keys()[-1]
    pc.book.sign("k", "one", A)
    shutil.rmtree(pc.book.folder)
    signed, _seconds, stay = pc.book.mend()
    assert stay == 0 and signed.number == "S-0001" and "I go on with a new book" in signed.text and pc.book.check() == ([signed], []) and pc.asked.count("create") == 1
    assert pc.book.keys() == [{**key, "made": NOON.isoformat(timespec="seconds")}]


def test_a_whole_book_of_somebody_else_does_not_become_yours_when_it_is_put_in_order(pc):
    pc.book.sign("k", "one", A)
    shutil.rmtree(pc.book.folder)
    pc.book.folder.mkdir()
    (pc.book.folder / bk.KEYS).write_text('{"keys": []}', encoding="utf-8")
    forged(pc.book)
    assert "S-0001" in pc.book.check()[1][0]
    signed, _seconds, stay = pc.book.mend()
    assert stay == 0 and pc.book.check() == ([signed], []) and pc.book.signed_for("k", B) is None


def test_only_the_lines_before_the_first_wrong_one_stay(pc):
    for text, sha in (("one", A), ("two", A), ("three", B)):
        pc.book.sign("k", text, sha)
    rows = lines(pc.book)
    (pc.book.folder / bk.LINES).write_bytes(b"\n".join([rows[0], rows[1].replace(b"two", b"twe"), rows[2]]) + b"\n")
    signed, _seconds, stay = pc.book.mend()
    assert (stay, signed.number) == (1, "S-0002") and pc.book.check()[1] == [] and pc.book.signed_for("k", B) is None


def test_a_no_at_the_pin_changes_nothing(pc):
    from own_signature.hello import HelloError
    pc.book.sign("k", "one", A)
    forged(pc.book)
    before = lines(pc.book)
    pc.no["sign"] = HelloError("You closed the Windows window", "UserCanceled")
    with pytest.raises(bk.BookError, match="closed the Windows window"):
        pc.book.mend()
    assert lines(pc.book) == before and kept(pc.book) == [] and pc.book.check()[1]


def test_when_the_key_is_gone_as_well_a_new_one_starts_a_new_book(pc):
    pc.book.sign("k", "one", A)
    pc.book.sign("k", "two", A)
    cut(pc.book, 1)
    pc.held.clear()
    pc.later()
    pc.next = 1
    signed, _seconds, stay = pc.book.mend()
    assert stay == 0 and pc.book.check() == ([signed], []) and pc.asked.count("create") == 2 and len(pc.book.keys()) == 1


def test_lines_of_an_earlier_key_stay_and_so_does_that_key(pc):
    pc.book.sign("k", "one", A)
    pc.held.clear()
    pc.later()
    pc.next = 1
    pc.book.new_key()
    pc.book.sign("k", "two", B, again=True)
    pc.book.sign("k", "three", B)
    cut(pc.book, 2)
    _signed, _seconds, stay = pc.book.mend()
    assert stay == 2 and len(pc.book.keys()) == 2 and kept(pc.book, bk.KEYS) == [] and pc.book.check()[1] == [] and pc.book.signed_for("k", A)
    pc.held.clear()                                                          # and after the next new key, what was put in order before stays so
    pc.later()
    assert pc.book.look().wrong == [] and len(pc.book.look().waiting) == 3


# ---- marks that are not Shield's

def mark(pc, **change):
    """A copy of the newest mark, with something else in it: what another program can add."""
    data = {**json.loads(pc.log.lines[0].partition(" 1 ")[2]), **change}
    pc.log.lines.insert(0, "EverydayAI signature mark 1 " + json.dumps({k: v for k, v in data.items() if v is not None}))
    pc.restart()


@pytest.mark.parametrize("change", [{"sha": B}, {"sha": "x"}, {"sha": ""}, {"sha": None}, {"signature": "AAAA"}, {"signature": None}, {"public": "x", "sha": B}, {"public": None, "sha": B}, {"public": hand.public(1), "sha": B}])
def test_a_line_that_only_carries_the_name_of_shield_is_said_and_can_be_put_aside(pc, change):
    pc.book.sign("k", "one", A)
    real = pc.log.lines[0]
    mark(pc, **change)
    if change.get("sha", B) == B and "sha" not in change:                    # the same line of the book under it: nothing is claimed that is not so
        assert pc.book.check()[1] == []
        return
    assert pc.book.check()[1] == ["1 line(s) in Windows' own log carry the name of Shield and are not from Shield"] and pc.book.things_for("k") == {}
    pc.book.mend()
    pc.restart()
    assert pc.book.check()[1] == [] and pc.book.signed_for("k", A) and real in pc.log.lines


def test_a_right_signature_of_another_key_is_not_yours_and_only_a_few_keys_are_asked_about(pc):
    pc.book.sign("k", "one", A)
    shutil.rmtree(pc.book.folder)
    said = b"anything"
    for n in range(6):
        mark(pc, name=f"other {n}", public=hand.public(1), sha=bk.digest(said), signature=hand.sign(said, 1), number=f"S-9{n:03}")
    pc.asked.clear()
    assert pc.book.check()[1] == ["S-0001, signed 2026-05-20 12:00, is not in the book any more. Windows' own log still knows it", "6 line(s) in Windows' own log carry the name of Shield and are not from Shield"]
    assert pc.asked.count("state") == bk.STRANGERS == 3                       # yours was there first, so it is asked about; and not the hundreds that a program could add


def test_another_kind_of_line_is_left_alone(pc):
    pc.book.sign("k", "one", A)
    mark(pc, kind="something later")
    assert pc.book.check()[1] == []


# ---- the marks are kept

def test_the_newest_mark_is_written_again_after_a_day_or_when_the_log_forgot_it(pc):
    assert pc.book.keep_marks() and pc.log.lines == []                       # nothing is signed yet
    pc.book.sign("k", "one", A)
    pc.book.sign("k", "two", A)
    assert pc.book.keep_marks() and len(pc.log.lines) == 2
    pc.today += timedelta(days=1)
    assert pc.book.keep_marks() and len(pc.log.lines) == 3 and '"S-0002"' in pc.log.lines[0]
    pc.log.lines.clear()
    pc.restart()
    assert pc.book.keep_marks() and pc.book.keep_marks() and len(pc.log.lines) == 1
    cut(pc.book, 1)
    assert pc.book.keep_marks() and len(pc.log.lines) == 1                   # not while something is wrong


def test_the_mark_of_the_newest_line_is_looked_for_and_no_other(pc):
    pc.book.sign("k", "one", A)
    pc.today += timedelta(days=2)
    pc.book.end("k", "x", A)                                                 # a fresh mark, of something else
    pc.log.lines.append("EverydayAI signature mark 1 " + json.dumps({k: v for k, v in json.loads(pc.log.lines[-1].partition(" 1 ")[2]).items() if k != "at"}))
    pc.restart()
    assert pc.book.keep_marks() and len(pc.log.lines) == 4 and '"signed"' in pc.log.lines[0]


def test_the_mark_names_the_key_that_signed_the_newest_line(pc):
    pc.book.sign("k", "one", A)
    pc.held.clear()
    pc.later()
    pc.next = 1
    key = pc.book.new_key()
    pc.book.sign("k", "two", B, again=True)
    pc.log.lines.clear()
    pc.restart()
    assert pc.book.keep_marks() and json.loads(pc.log.lines[0].partition(" 1 ")[2])["name"] == key["name"]


def test_what_you_took_back_is_marked_again_too(pc):
    allowed(pc, "C:\\Work\\Demo")
    pc.chats.end("My chat")
    pc.log.lines.clear()
    pc.restart()
    assert pc.book.keep_marks() and pc.book.keep_marks() and sorted(json.loads(t.partition(" 1 ")[2])["kind"] for t in pc.log.lines) == ["ended", "signed"]


def test_a_log_that_takes_nothing_does_not_stop_a_signature(pc):
    pc.log.no = OSError("no")
    one, _ = pc.book.sign("k", "one", A)
    assert pc.book.check() == ([one], []) and not pc.book.keep_marks() and pc.unread == "no"
    allowed(pc, "C:\\Work\\Demo")
    pc.today += timedelta(minutes=1)
    assert pc.chats.end("My chat") and cp.active(pc.chats.permits(), "My chat", pc.today + timedelta(minutes=1)) is None      # the file still knows it


# ---- taking back

def test_what_you_took_back_counts_again_when_you_sign_it_again(pc):
    pc.book.sign("tasks", "mine", things={"task": A, "other": B})
    pc.today += timedelta(minutes=1)
    pc.book.end("tasks", "task", A)
    assert pc.book.things_for("tasks") == {"other": B}
    pc.today += timedelta(minutes=1)
    pc.book.sign("tasks", "mine", things={"task": A})
    assert pc.book.things_for("tasks") == {"task": A, "other": B}
    pc.today += timedelta(minutes=1)
    pc.book.end("tasks", "task", A)
    assert pc.book.things_for("tasks") == {"other": B} and len(pc.book.ends().all) == 2


def test_everything_that_was_taken_back_is_kept_also_without_the_log(pc):
    pc.book.sign("tasks", "mine", things={"task": A, "other": B, "third": A})
    pc.book.end("tasks", "task", A), pc.book.end("tasks", "other", B)        # in the same second as the signature
    assert pc.book.things_for("tasks") == {"third": A}
    pc.log.lines[:] = ['EverydayAI signature mark 1 {"kind": "ended"}', 'EverydayAI signature mark 1 {"kind": "ended", "what": "x"}', *(t for t in pc.log.lines if '"signed"' in t)]
    pc.restart()
    assert pc.book.things_for("tasks") == {"third": A}


def test_a_list_of_what_was_taken_back_that_cannot_be_read_is_no_list(pc):
    pc.book.sign("tasks", "mine", things={"task": A})
    for odd in ("{", "[]", '{"ended": 7}', '{"ended": [7, ["a"], ["a", 7], ["a", "odd"]]}', '{"other": 1}'):
        (pc.book.folder / bk.ENDED).write_text(odd, encoding="utf-8")
        assert pc.book.things_for("tasks") == {"task": A}


# ---- one PIN for several kinds

def test_one_signature_for_things_of_several_kinds(pc):
    pins = pc.asked.count("sign")
    signed, seconds = pc.book.sign_together([Part("tasks", "My task", {"t": A}), Part("chats", "My chat", {"c": B}, {"c": {"x": 1}})])
    assert pc.asked.count("sign") == pins + 1 and (signed.kind, signed.text, signed.things, seconds) == ("many", "My task; My chat", {}, 4.0)
    assert pc.book.things_for("tasks") == {"t": A} and pc.book.things_for("chats") == {"c": B} and pc.book.parts_of("chats")[0][1].data == {"c": {"x": 1}} and pc.book.parts_of("tasks")[0][1].text == "My task"
    pc.held.clear()
    pc.later()
    pc.next = 1
    pc.book.new_key()
    with pytest.raises(bk.BookError, match="Own Signature first"):          # what you signed before does not count yet, and nobody asked you about it
        pc.book.sign_together([Part("tasks", "x", {"t": A}), Part("chats", "y", {"c": B})])
    pc.book.sign("k", "go on", A, again=True)
    single, _ = pc.book.sign_together([Part("tasks", "Another", {"u": B})])
    said = json.loads(json.loads(lines(pc.book)[-1])["said"])
    assert set(said) == {"number", "when", "key", "before", "kind", "text", "subject", "things"}
    assert single.kind == "tasks" and pc.book.things_for("tasks") == {"t": A, "u": B}
    for wrong in ([Part("tasks", "x", {"t": "short"}), Part("chats", "y", {"c": B})], [Part("tasks", " ", {"t": A}), Part("chats", " ", {"c": B})]):
        with pytest.raises(ValueError):
            pc.book.sign_together(wrong)


def test_the_parts_belong_to_the_signature(pc):
    said = json.dumps({"number": "S-0001", "when": "w", "kind": "many", "text": "t", "subject": B, "key": fingerprint(hand.public()), "before": "", "parts": [{"kind": "tasks", "text": "t", "things": {"t": A}}]})
    (pc.book.folder / bk.LINES).write_text(json.dumps({"said": said, "signature": hand.sign(bk.HEAD + said.encode())}) + "\n", encoding="utf-8")
    assert pc.book.check() == ([], ["line 1 (S-0001) names other things than it was signed for"])
