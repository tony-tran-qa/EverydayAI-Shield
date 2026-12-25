"""to_sign.py: everything that waits for a signature in one form, and one PIN for all of it."""
import types
from datetime import datetime

import pytest

import approvals
import evidence_view
import to_sign
from own_signature import book as bk
from own_signature.lines import Part
from tests.support import load_check
from tests.support import signing_stand_in as hand
from tests.support.signing import ask, press

A = "a" * 64
NOW = datetime(2026, 5, 20, 12).astimezone()


def check(name, waits=(), counts=(), after=(), confirm=(), **more):
    """A made-up check that has something to sign."""
    m = types.SimpleNamespace(SIGNS=f"Things of {name}", log=[], sign_choices=lambda config: [(k, f"{k} of {name}\n\nmore") for k in waits], waiting=lambda: len(waits),
                              part=lambda config, keys: Part(name, f"{name}: {', '.join(keys)}", {k: A for k in keys}), confirms=lambda key: key in confirm, **more)
    m.signed = lambda config, keys, line: m.log.append((list(keys), line.number)) or list(after)
    if counts:
        m.in_force = lambda config: [(k, f"{k} counts") for k in counts]
    return m


@pytest.fixture
def book(tmp_path):
    one = bk.Book(tmp_path / "home" / "signatures", hand.StandIn(), lambda: NOW)
    one.new_key()
    return one


def test_a_check_takes_part_by_having_the_functions_and_being_switched_on():
    one, two, three = check("one", ["a"]), check("two", ["b", "c"]), types.SimpleNamespace(SIGNS="no functions")
    modules = {"one": one, "two": two, "three": three}
    assert list(to_sign.sources(modules, {})) == ["one", "two"] and to_sign.count(modules, {}) == 3
    off = {"checks": {"two": {"enabled": False}, "one": None}}
    assert list(to_sign.sources(modules, off)) == ["one"] and to_sign.count(modules, off) == 1


def test_all_lines_in_one_list_the_named_check_first():
    modules = {"one": check("one", ["a"], confirm=["a"], refuse=lambda c, k: ""), "two": check("two", ["b"], counts=["old"])}
    waits, counts, wrong = to_sign.collect(modules, {}, first="two")
    assert waits == [to_sign.Line("two", "Things of two", "b", "b of two\n\nmore"), to_sign.Line("one", "Things of one", "a", "a of one\n\nmore", True, True)] and waits[0].title == "b of two"
    assert counts == [to_sign.Line("two", "Things of two", "old", "old counts")] and wrong == []
    assert [x.source for x in to_sign.collect(modules, {})[0]] == ["one", "two"]


def test_a_check_that_cannot_tell_does_not_hide_the_others():
    def no(exc):
        def boom(_config):
            raise exc
        return boom
    bad, worse = check("bad"), check("worse")
    bad.sign_choices, worse.sign_choices = no(bk.BookError("the book is damaged")), no(KeyError("x"))
    waits, _counts, wrong = to_sign.collect({"bad": bad, "worse": worse, "one": check("one", ["a"])}, {})
    assert [x.key for x in waits] == ["a"] and wrong == ["Things of bad: it could not be told what waits here (the book is damaged)", "Things of worse: it could not be told what waits here (KeyError)"]


def test_one_pin_signs_things_of_several_checks(book):
    one, two = check("one", ["a", "b"], after=["and one more thing"]), check("two", ["c"])
    lines = to_sign.collect({"one": one, "two": two}, {})[0]
    ok, said = to_sign.sign({"one": one, "two": two}, {}, lines, book)
    assert ok and said == ["S-0001: one: a, b.", "S-0001: two: c.", "and one more thing"] and book.windows.asked.count("sign") == 1
    assert book.things_for("one") == {"a": A, "b": A} and book.things_for("two") == {"c": A} and one.log == [(["a", "b"], "S-0001")] and two.log == [(["c"], "S-0001")]
    assert to_sign.sign({}, {}, [], book) == (False, ["Nothing was ticked, so nothing was signed."])


def test_nothing_is_signed_when_one_of_them_is_not_as_it_was_shown(book):
    one, two = check("one", ["a"]), check("two", ["c"])

    def changed(config, keys):
        raise bk.BookError("Nothing was signed: c is not as you were shown any more")
    two.part = changed
    modules = {"one": one, "two": two}
    assert to_sign.sign(modules, {}, to_sign.collect(modules, {})[0], book) == (False, ["Nothing was signed: c is not as you were shown any more."])
    two.part = lambda config, keys: (_ for _ in ()).throw(PermissionError())
    assert to_sign.sign(modules, {}, to_sign.collect(modules, {})[0], book) == (False, ["Nothing was signed (PermissionError)."])
    assert book.check() == ([], []) and one.log == [] and "sign" not in book.windows.asked


def test_without_a_key_it_says_where_to_make_one(tmp_path):
    one = check("one", ["a"])
    empty = bk.Book(tmp_path / "none", hand.StandIn())
    assert to_sign.sign({"one": one}, {}, to_sign.collect({"one": one}, {})[0], empty) == (False, ["There is no key yet. Make it on the card Own Signature first."])


def test_what_comes_after_the_signature_can_fail_without_a_wrong_answer(book):
    one, two = check("one", ["a"]), check("two", ["c"], after=["fine"])
    one.signed = lambda config, keys, line: 1 / 0
    ok, said = to_sign.sign({"one": one, "two": two}, {}, to_sign.collect({"one": one, "two": two}, {})[0], book)
    assert ok and "It is signed, but something after it did not work: ZeroDivisionError." in said[2] and said[3] == "fine"
    one.signed = lambda config, keys, line: (_ for _ in ()).throw(bk.BookError("the file is held"))
    assert "did not work: the file is held." in to_sign.sign({"one": one}, {}, to_sign.collect({"one": one}, {})[0], book)[1][1]


def test_the_book_of_this_user_is_used_when_none_is_handed_in(monkeypatch, tmp_path):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    one = check("one", ["a"])
    assert "no key yet" in to_sign.sign({"one": one}, {}, to_sign.collect({"one": one}, {})[0])[1][0]


def test_no_and_taking_back():
    one = check("one", ["a"], refuse=lambda config, key: f"{key}: no", take_back=lambda config, key: (_ for _ in ()).throw(bk.BookError("not now")))
    line = to_sign.Line("one", "g", "a", "t")
    assert to_sign.decide({"one": one}, {}, line, "refuse") == (True, "a: no") and to_sign.decide({"one": one}, {}, line, "take_back") == (False, "It did not work: not now.")
    one.refuse = lambda config, key: (_ for _ in ()).throw(PermissionError())
    assert to_sign.decide({"one": one}, {}, line, "refuse") == (False, "It did not work: PermissionError.")


def test_the_checks_of_shield_that_have_something_to_sign():
    modules = {name: load_check(name) for name in ("own_signature", "command_approvals", "product_notes", "suspicious_processes")}
    assert set(to_sign.sources(modules, {})) == set(modules) and all(m.waiting() == 0 for m in modules.values())
    assert len({m.SIGNS for m in modules.values()}) == 4


# ---- your words (the card own_signature)

@pytest.fixture
def words(book, monkeypatch):
    ck = load_check("own_signature")
    monkeypatch.setattr(ck, "_book", lambda: book)
    log = approvals.ApprovalLog(book.folder.parent / "approvals", clock=lambda: NOW)
    for text in ("1. yes", "2. Yes", "do it"):
        log.give(text, ["service"], "the demo", 1)
    return types.SimpleNamespace(ck=ck, log=log, book=book)


def test_your_words_wait_until_you_answer_or_sign_them(words, monkeypatch):
    ck = words.ck
    words.log.review("A-0002", "confirmed")
    ck.run({})
    assert ck.waiting() == 2
    found = ask(ck, {})
    assert [k for k, _t in found] == ["A-0003", "A-0001"] and found[1][1].startswith("A-0001, 2026-05-20 12:00: \u201c1. yes\u201d\n") and "Covers: service" in found[1][1] and "For: the demo" in found[1][1]
    assert ck.confirms("A-0001")
    ok, said = press(ck, {}, ["A-0001"])
    assert ok and said == ["S-0001: These are my words, as they were written down: A-0001."] and approvals.reviews(words.log.rows()) == {"A-0001": "confirmed", "A-0002": "confirmed"}
    ck.run({})
    assert ck.waiting() == 1 and [k for k, _t in ask(ck, {})] == ["A-0003"]


def test_a_line_that_was_used_for_something_else_is_not_ticked_from_the_start(words, monkeypatch):
    monkeypatch.setattr(evidence_view, "used", lambda: {"A-0003": evidence_view.Use("Self-check: NOT AS WRITTEN", "expired", ("k",))})
    found = dict(ask(words.ck, {}))
    assert "NOT AS WRITTEN" in found["A-0003"] and not words.ck.confirms("A-0003") and words.ck.confirms("A-0001")


def test_a_line_that_changed_after_it_was_shown_is_not_signed(words):
    ask(words.ck, {})
    words.log.path.write_bytes(words.log.path.read_bytes().replace(b"do it", b"do more"))
    ok, said = press(words.ck, {}, ["A-0003"])
    assert not ok and said[0].startswith("Nothing was signed") and words.book.check() == ([], []) and ask(words.ck, {}) == []
