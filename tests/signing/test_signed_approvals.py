"""signed_approvals: one signature under exactly the lines that were shown; a line that is changed later is not signed any more."""
import json
from datetime import datetime

import pytest

import approvals
import evidence_view as view
import signed_approvals as sa
from own_signature import book as bk
from own_signature import hello as hl
from tests.support import signing_stand_in as hand
from tests.support import load_check

ck = load_check("own_signature")
NOW = datetime(2026, 3, 10, 9).astimezone()


@pytest.fixture
def pc(tmp_path, monkeypatch):
    class Pc:
        hello, log = hand.StandIn(), approvals.ApprovalLog(tmp_path / "approvals", clock=lambda: NOW)
        book = bk.Book(tmp_path / "signatures", hello, lambda: NOW)

        def states(self):
            return sa.states(self.log.rows(), self.book)

        def sign(self, *numbers):
            all_ = sa.digests(self.log.rows())
            return sa.sign(self.log, self.book, {n: all_[n] for n in numbers or all_})

        def rewrite(self, change):
            """Change the log by hand and mend its chain, as a program with the owner's rights could."""
            rows = change([{k: v for k, v in r.items() if k != "chain"} for r in self.log.rows()])
            for p in self.log.folder.glob("*"):
                p.unlink()
            for r in rows:
                self.log._add(lambda _rows, _now, r=r: r)
            assert self.log.problem() == ""
    box = Pc()
    for words in ("push it", "send it", "delete it"):
        box.log.give(words, ["push"], "demo", 1)
    monkeypatch.setattr(ck, "_book", lambda: box.book)
    monkeypatch.setitem(ck._last, "state", "")
    return box


def test_one_pin_signs_all_lines_and_confirms_the_ones_without_an_answer(pc):
    assert pc.states() == ({}, [])
    pc.log.review("A-0002", "confirmed")
    pc.book.new_key()
    signed = pc.sign()
    assert signed.number == "S-0001" and signed.text == "These are my words, as they were written down: A-0001 to A-0003." and pc.hello.asked == ["create", "sign"]
    assert pc.states() == ({"A-0001": "signed", "A-0002": "signed", "A-0003": "signed"}, [])
    assert approvals.reviews(pc.log.rows()) == dict.fromkeys(("A-0001", "A-0002", "A-0003"), "confirmed") and sum(r["lasts"] == "review" for r in pc.log.rows()) == 3
    pc.log.give("later", ["push"], "demo", 1)
    assert "A-0004" not in pc.states()[0]


def test_a_line_that_was_changed_or_taken_out_shows_although_the_log_looks_right(pc):
    pc.book.new_key()
    pc.sign("A-0001", "A-0003")
    pc.rewrite(lambda rows: [{**r, "scope": "everything"} if r.get("id") == "A-0001" and r["lasts"] == "limited" else r for r in rows])
    states, gone = pc.states()
    assert states == {"A-0001": "changed", "A-0003": "signed"} and gone == []              # only the one that was changed
    r = ck.run({})
    assert r.status == "FAIL" and "[!] A-0001 was changed after you signed it" in r.details and "not as you signed them" in r.message and "AI Evidence" in r.remediation
    pc.rewrite(lambda rows: [r for r in rows if r.get("id") != "A-0003"])
    assert pc.states()[1] == ["A-0003"] and "[!] A-0003 is gone from the approvals log" in ck.run({}).details


def test_the_line_itself_must_be_there_an_answer_or_an_end_is_not_enough(pc):
    pc.book.new_key()
    pc.sign()
    pc.log.take_back("A-0002", "stop")
    pc.rewrite(lambda rows: [r for r in rows if not (r["lasts"] == "limited" and r["decision"] == "approved" and r["id"] in ("A-0001", "A-0002"))])
    assert pc.states() == ({"A-0003": "signed"}, ["A-0001", "A-0002"])                    # an answer to A-0001 and the end of A-0002 are left


def test_a_second_line_with_the_same_number_does_not_take_its_place(pc):
    pc.book.new_key()
    pc.sign()
    pc.log._add(lambda rows, now: {**{k: v for k, v in rows[0].items() if k != "chain"}, "scope": "everything"})
    assert pc.states()[0]["A-0001"] == "signed" and view.entries(pc.log.rows(), NOW)[-1].scope == "demo"


def test_the_card_counts_the_signed_ones(pc):
    pc.book.new_key()
    assert not any("approval" in d for d in ck.run({}).details)
    pc.sign()
    r = ck.run({})
    assert r.status == "PASS" and r.details[-1] == "3 approval(s) are signed, all as you signed them" and r.details[0].endswith("These are my words, as they were written down: A-0001 to A-0003.")


def test_an_end_or_an_answer_does_not_change_what_was_signed(pc):
    pc.book.new_key()
    pc.sign()
    pc.log.take_back("A-0001", "stop")
    pc.log.review("A-0002", "disputed")
    assert set(pc.states()[0].values()) == {"signed"}


def test_only_what_was_shown_is_signed(pc):
    pc.book.new_key()
    now = sa.digests(pc.log.rows())
    for shown in ({}, {"A-0001": "0" * 64}, {**now, "A-0009": "0" * 64}):
        with pytest.raises(bk.BookError, match="not the ones you were shown"):
            sa.sign(pc.log, pc.book, shown)
    pc.log.path.write_text(pc.log.path.read_text(encoding="utf-8").replace("push it", "pull it"), encoding="utf-8")
    with pytest.raises(bk.BookError, match="changed outside the program"):
        sa.sign(pc.log, pc.book, now)
    assert pc.hello.asked == ["create"]


def test_a_no_from_windows_confirms_nothing(pc):
    pc.book.new_key()
    pc.hello.no["sign"] = hl.HelloError("You closed the Windows window", "UserCanceled")
    with pytest.raises(bk.BookError, match="closed the Windows window"):
        pc.sign()
    pc.hello.no.clear()
    pc.hello.seconds = 0.2
    with pytest.raises(bk.BookError, match="did not ask you"):
        pc.sign()
    assert approvals.reviews(pc.log.rows()) == {} and pc.states() == ({}, []) and pc.book.check() == ([], [])


def test_a_book_that_is_not_in_order_signs_nothing(pc):
    pc.book.new_key()
    pc.sign()
    lines = pc.book.folder / bk.LINES
    good = lines.read_text(encoding="utf-8")
    lines.write_text(good.replace("my words", "MY words"), encoding="utf-8")
    assert pc.states() == ({}, [])
    lines.write_text(good, encoding="utf-8")
    pc.book.sign("other", "one more", "a" * 64)
    lines.write_text(lines.read_text(encoding="utf-8").replace("one more", "two more"), encoding="utf-8")
    assert pc.states() == ({}, [])                                                        # the first line is still right, but the book is not
    lines.write_text(good, encoding="utf-8")
    (pc.book.folder / bk.KEYS).write_text("{", encoding="utf-8")
    assert pc.states() == ({}, [])


def test_what_is_signed_is_put_together_in_the_same_way_tomorrow():
    """The SHA-256 of a line stands in the signature. Another order, or other letters for an é, and everything that is signed would look changed."""
    row = {"ts": "2026-05-20T12:00:00-04:00", "id": "A-0001", "covers": ["push"], "lasts": "limited", "decision": "approved", "words": "oui, é", "uses": 1, "chain": "not in it"}
    assert sa.digests([row]) == sa.digests([dict(reversed(row.items())) | {"chain": "another"}]) == {"A-0001": "10c3135070c81ae630f50bb784f6826fc74608d1aafcc0e9f3668a23c8c53057"}


def test_the_thread_of_the_window_is_told_when_windows_was_not_asked_yet(pc):
    pc.book.new_key()
    pc.sign("A-0001")
    pc.hello.restart()
    with pytest.raises(bk.NotAsked):
        sa.states(pc.log.rows(), pc.book, ask=False)
    assert pc.states()[0] == {"A-0001": "signed"} == sa.states(pc.log.rows(), pc.book, ask=False)[0]


def test_the_book_is_next_to_the_log(tmp_path):
    assert sa.book_of(approvals.ApprovalLog(tmp_path / "x" / "approvals")).folder == tmp_path / "x" / "signatures"
    assert sa.book_of(approvals.ApprovalLog()).folder == bk.default_folder()


def test_numbers_are_said_shortly():
    assert sa.spoken(["A-0007", "A-0001", "A-0003", "A-0002"]) == "A-0001 to A-0003, A-0007" and sa.spoken(["A-0009", "A-0010"]) == "A-0009 to A-0010" and sa.spoken([]) == ""


# ---- one line about many things

def test_the_list_belongs_to_the_signature(pc):
    pc.book.new_key()
    a, b = "a" * 64, "b" * 64
    signed, _s = pc.book.sign("files", "two", things={"x": a, "y": b})
    assert signed.subject == bk.digest_of({"x": a, "y": b}) and signed.things == {"x": a, "y": b} and pc.book.signed_for("files", signed.subject) == signed
    pc.book.sign("files", "one again", things={"x": b})
    pc.book.sign("other", "another kind", things={"z": a})
    assert pc.book.things_for("files") == {"x": b, "y": b} and pc.book.things_for("none") == {}
    for bad in ({"x": "7"}, {"x": a, "y": a + "\n"}):
        with pytest.raises(ValueError):
            pc.book.sign("files", "t", things=bad)


def test_a_list_that_does_not_fit_its_sum_is_not_taken(pc):
    """Only the holder of the key could write this, so it is a fault and not an attack. It is still not taken."""
    pc.book.new_key()
    pc.book.sign("files", "one", things={"x": "a" * 64})
    row = json.loads((pc.book.folder / bk.LINES).read_bytes())
    said = json.dumps({**json.loads(row["said"]), "things": {"x": "b" * 64}})
    (pc.book.folder / bk.LINES).write_text(json.dumps({"said": said, "signature": hand.sign(bk.HEAD + said.encode())}) + "\n", encoding="utf-8")
    assert pc.book.check() == ([], ["line 1 (S-0001) names other things than it was signed for"]) and pc.book.things_for("files") == {}


# ---- the page

def test_the_page_shows_what_is_signed_and_a_dispute_stands_above_it(pc):
    pc.book.new_key()
    pc.sign("A-0001", "A-0002")
    pc.log.review("A-0002", "disputed")
    found = view.entries(pc.log.rows(), NOW, {**pc.states()[0], "A-0003": "changed"})
    assert [(e.number, e.review) for e in found] == [("A-0003", "changed"), ("A-0002", "disputed"), ("A-0001", "signed")]
    assert view.summary(found) == "3 approval(s): 1 to check, 0 confirmed, 1 signed, 1 disputed." and [e.number for e in view.matching(found, view.TO_CHECK)] == ["A-0003"]
