"""own_signature: only what the owner signed counts. A changed text, another key, a line taken out, an odd key or signature: none of them passes."""
import base64
import json
import os
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from tests.support import signing_stand_in as hand

from own_signature import book as bk
from own_signature import hello as hl
from own_signature.rsa_check import BadKey, _part, fingerprint, is_signed, numbers
from process_utils import start_looking
from tests.support import load_check

ck = load_check("own_signature")
A, B = "a" * 64, "b" * 64


def b64(data):
    return base64.b64encode(data).decode("ascii")


# ---- is it signed

def test_a_right_signature_passes_and_every_other_one_does_not():
    key, good = hand.public(), hand.sign(b"yes")
    assert is_signed(key, b"yes", good)
    assert not is_signed(key, b"yes.", good) and not is_signed(hand.public(1), b"yes", good) and not is_signed(key, b"yes", hand.sign(b"yes", 1))
    raw = base64.b64decode(good)
    for bad in (raw[:-1] + bytes([raw[-1] ^ 1]), raw[:-1], raw + b"\0", b"\0" + raw, b"", b"\0" * 256, b"\xff" * 256, (int.from_bytes(raw, "big") + numbers(key)[0]).to_bytes(257, "big")):
        assert not is_signed(key, b"yes", b64(bad))
    for odd in ("not base64!", None, 7, good + "\n", "é"):
        assert not is_signed(key, b"yes", odd)


def test_a_signature_as_large_as_the_key_or_larger_is_refused():
    """The same number with the key added once more would be right as well. There is one right signature, not two."""
    n = numbers(hand.public())[0]
    for text in range(200):
        s = int.from_bytes(base64.b64decode(hand.sign(b"%d" % text)), "big")
        if s + n < 1 << 2048:
            assert not is_signed(hand.public(), b"%d" % text, b64((s + n).to_bytes(256, "big")))
            return
    pytest.fail("no example was found")


def test_only_the_whole_padded_block_counts():
    good = hand.block_of(b"yes")
    short = b"\0\1" + b"\xff" * 8 + b"\0" + good[-51:]
    for block in (short + b"\0" * (256 - len(short)), good[:1] + b"\2" + good[2:], good[:100] + b"\xfe" + good[101:], b"\0\1" + b"\xff" * (253 - 32) + b"\0" + good[-32:]):
        assert len(block) == 256 and not is_signed(hand.public(), b"yes", hand.raw_sign(block))
    assert is_signed(hand.public(), b"yes", hand.raw_sign(good))


def test_only_a_key_as_windows_hello_makes_them_is_a_key():
    raw = base64.b64decode(hand.public())
    n = numbers(hand.public())[0]
    small = hand.public_of(hand.PRIMES[0][0])
    for bad in ("", "x", None, b64(b""), b64(raw[:-1]), b64(raw + b"\0"), b64(b"\x31" + raw[1:]), b64(raw.replace(b"\x86\xf7", b"\x86\xf8")), small, hand.public_of(n, 3), b64(b"\x30\x80"), b64(b"\x30\x83\0\0\1x"), b64(b"\x30\x82\1")):
        with pytest.raises(BadKey):
            numbers(bad)
        with pytest.raises(BadKey):
            is_signed(bad, b"yes", hand.sign(b"yes"))


def test_a_key_with_something_added_inside_is_no_key():
    n, e = numbers(hand.public())
    head = bytes.fromhex("300d06092a864886f70d0101010500")
    pair = hand._number(n) + hand._number(e)
    for bits, pad in ((b"\0" + hand._der(0x30, pair + hand._number(1)), b""), (b"\0" + hand._der(0x30, pair) + b"\0", b""), (b"\1" + hand._der(0x30, pair), b""), (b"\0" + hand._der(0x30, pair), b"\5\0")):
        with pytest.raises(BadKey):
            numbers(b64(hand._der(0x30, head + hand._der(3, bits) + pad)))


def test_a_part_that_is_cut_short_is_refused():
    assert _part(b"\x02\x02abc", 2) == (b"ab", b"c")
    for data in (b"\x02\x05ab", b"\x02\x82\0\5ab", b"\x02\x82", b"\x02"):
        with pytest.raises(BadKey):
            _part(data, 2)


def test_the_name_of_a_key_is_short_and_differs():
    one = fingerprint(hand.public())
    assert len(one.split("-")) == 8 and all(len(p) == 4 for p in one.split("-")) and one != fingerprint(hand.public(1))


def test_another_library_agrees():
    crypto = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    key = crypto.generate_private_key(65537, 2048)
    public = b64(key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
    assert is_signed(public, b"x", b64(key.sign(b"x", padding.PKCS1v15(), hashes.SHA256())))
    assert not is_signed(public, b"x", b64(key.sign(b"x", padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())))
    assert not is_signed(public, b"x", b64(key.sign(b"x", padding.PKCS1v15(), hashes.SHA512())))
    serialization.load_der_public_key(base64.b64decode(hand.public())).verify(base64.b64decode(hand.sign(b"x")), b"x", padding.PKCS1v15(), hashes.SHA256())


# ---- asking Windows

def windows(said, calls=None):
    def run(cmd, **k):
        (calls if calls is not None else []).append((cmd, k))
        if isinstance(said, Exception):
            raise said
        return SimpleNamespace(stdout=said if isinstance(said, str) else json.dumps(said))
    return hl.Hello(run, True, lambda stop: None)


OK = {"status": "Success", "public": "P", "signature": "S", "ms": 2500}


def test_the_question_goes_in_as_data_and_never_as_a_command():
    calls = []
    answer = windows(OK, calls).sign("x'; calc", b"\0data")
    cmd, k = calls[0]
    assert answer == hl.Answer("P", "S", 2.5) and cmd[-1] == hl.SCRIPT and not any("calc" in part for part in cmd) and '"' not in hl.SCRIPT
    assert json.loads(k["input"]) == {"do": "sign", "name": "x'; calc", "data": b64(b"\0data")} and k["timeout"] == hl.WAIT
    assert windows(OK, calls).state("n").public == "P" and json.loads(calls[1][1]["input"]) == {"do": "open", "name": "n"} and calls[1][1]["timeout"] == hl.ASK_WAIT
    assert windows(OK, calls).create("n").public == "P" and json.loads(calls[2][1]["input"]) == {"do": "create", "name": "n"}


def test_every_no_from_windows_is_an_error_with_a_reason():
    for status, text in hl.TOLD.items():
        with pytest.raises(hl.HelloError, match=text[:20]) as e:
            windows({**OK, "status": status}).state("n")
        assert e.value.status == status
    for said, text in (({**OK, "status": "Stopped", "error": "signing: no such method"}, "at signing: no such method"), ({**OK, "status": "Stopped"}, "at an unknown step"), ({**OK, "status": "Odd"}, "said no .Odd"), ({**OK, "status": ""}, "no reason given"), ("", "could not be asked"), ("[]", "could not be asked"), ({"status": "Success"}, "could not be asked"),
                       ({**OK, "public": None}, "no key"), (PermissionError(), "could not be asked"), (subprocess.TimeoutExpired("x", 1), "no answer in time")):
        with pytest.raises(hl.HelloError, match=text):
            windows(said).state("n")
    with pytest.raises(hl.HelloError, match="no signature"):
        windows({**OK, "signature": ""}).sign("n", b"x")


def test_the_window_is_brought_forward_only_while_windows_asks():
    seen = []

    def front(stop):
        seen.append(threading.current_thread().name)
        assert stop.wait(5)
        seen.append("stopped")
    h = hl.Hello(lambda *a, **k: SimpleNamespace(stdout=json.dumps(OK)), True, front)
    h.state("n")
    assert seen == []
    h.sign("n", b"x")
    for t in threading.enumerate():
        if t.name == "hello-front":
            t.join(5)
    assert seen == ["hello-front", "stopped"]


def test_without_windows_nothing_is_started():
    with pytest.raises(hl.HelloError) as e:
        hl.Hello(lambda *a, **k: pytest.fail("started"), False, lambda stop: pytest.fail("started")).sign("n", b"x")
    assert e.value.status == "NotSupported"


def test_powershell_is_the_one_of_windows():
    assert hl.powershell({"SystemRoot": "R"}).startswith("R") and hl.powershell({}).startswith("C:") and hl.powershell({}).endswith("powershell.exe")


def test_the_script_never_gives_a_buffer_of_windows_to_a_method_by_itself():
    """That is what stopped it on a real PC after the key was made. The script tries one buffer at every start, so the test below finds it without a PIN."""
    assert "EncodeToBase64String" not in hl.SCRIPT and hl.SCRIPT.index("To-Text ($Buffer::DecodeFromBase64String") < hl.SCRIPT.index("RequestCreateAsync")


@pytest.mark.real_windows
@pytest.mark.skipif(os.name != "nt", reason="asks the real Windows; it opens no window")
def test_the_real_windows_answers_about_a_key_that_is_not_there():
    with pytest.raises(hl.HelloError) as e:
        hl.Hello().state("EverydayAI test key that is not there")
    assert e.value.status in ("NotFound", "NotSupported")


# ---- the book

@pytest.fixture
def hello():
    return hand.StandIn()


@pytest.fixture
def book(tmp_path, hello):
    return bk.Book(tmp_path / "signatures", hello, lambda: datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc))


def lines(book):
    return (book.folder / bk.LINES).read_bytes().splitlines()


def put(book, rows):
    """Other lines in the book. Windows' own log has forgotten about them, so that only the book itself is looked at (the log: test_signature_holds.py)."""
    (book.folder / bk.LINES).write_bytes(b"".join(r + b"\n" for r in rows))
    book.windows.log.lines.clear()
    book.windows.later()


def test_what_was_signed_is_found_again_and_nothing_else(book, hello):
    assert book.keys() == [] and book.check() == ([], []) and book.signed_for("k", A) is None
    with pytest.raises(bk.BookError, match="no key yet"):
        book.sign("k", "t", A)
    key = book.new_key()
    one, seconds = book.sign("start", "My folder é as it is now", A)
    assert (one.number, one.when, one.kind, one.text, one.subject, one.key, seconds) == ("S-0001", "2026-01-02T03:04:05+00:00", "start", "My folder é as it is now", A, fingerprint(key["public"]), 4.0)
    two, _ = book.sign("start", "x" * 900, A)
    assert two.number == "S-0002" and len(two.text) == bk.TEXT_LIMIT and book.check() == ([one, two], []) and book.signed_for("start", A) == two
    assert book.signed_for("start", B) is None and book.signed_for("other", A) is None and hello.asked == ["create", "sign", "sign"]
    assert json.loads(lines(book)[0])["said"].count("é") == 1 and not list(book.folder.glob("*.new"))


def test_a_signature_for_something_else_never_passes_for_one_of_these(book, hello):
    book.new_key()
    book.sign("k", "t", A)
    row = json.loads(lines(book)[0])
    row["signature"] = hand.sign(row["said"].encode())                       # the same text, without the words in front
    put(book, [json.dumps(row).encode()])
    assert book.check() == ([], ["line 1 is not what you signed"]) and bk.HEAD


@pytest.mark.parametrize("what", ["text", "subject", "number", "key", "signature", "said"])
def test_one_changed_word_shows(book, what):
    book.new_key()
    book.sign("k", "t", A)
    row = json.loads(lines(book)[0])
    if what in row:
        row[what] = row[what][:-6] + "AAAA=="  if what == "signature" else row[what] + " "
    else:
        said = json.loads(row["said"])
        said[what] = {"subject": B, "key": fingerprint(hand.public(1))}.get(what, said[what] + "x")
        row["said"] = json.dumps(said)
    put(book, [json.dumps(row).encode()])
    signed, wrong = book.check()
    assert signed == [] and wrong == ["line 1 is not what you signed"] and book.signed_for("k", A) is None
    with pytest.raises(bk.BookError, match="Nothing was signed: line 1"):
        book.sign("k", "t", A)


def test_a_line_with_another_number_does_not_follow(book):
    book.new_key()
    book.sign("k", "t", A)
    said = json.dumps({**json.loads(json.loads(lines(book)[0])["said"]), "number": "S-0007"})
    put(book, [json.dumps({"said": said, "signature": hand.sign(bk.HEAD + said.encode())}).encode()])
    assert book.check() == ([], ["line 1 (S-0007) does not follow the line before it: something was taken out or moved"])


def test_a_line_taken_out_moved_or_doubled_shows(book):
    book.new_key()
    for text in "abc":
        book.sign("k", text, A)
    a, b, c = lines(book)
    for rows, at in (([a, c], 2), ([b, c], 1), ([a, c, b], 2), ([a, a, b, c], 2), ([a, b, c, b], 4)):
        put(book, rows)
        signed, wrong = book.check()
        assert wrong[0].startswith(f"line {at} (S-") and "does not follow" in wrong[0] and len(signed) < len(rows) and book.signed_for("k", A) is None
    put(book, [a, b"{", c])
    assert book.check()[1] == ["line 2 cannot be read", "line 3 (S-0003) does not follow the line before it: something was taken out or moved"]
    for odd in (b"[]", b"7", b'{"said": "[]", "signature": ""}', b'{"said": 7}', b"\xff"):
        put(book, [odd])
        assert book.check() == ([], ["line 1 cannot be read"])


def test_a_new_key_keeps_the_old_signatures_and_an_added_key_is_not_yours(book, hello):
    first = book.new_key()
    one, _ = book.sign("k", "t", A)
    second = book.new_key()
    two, _ = book.sign("k", "u", A)
    assert [k["public"] for k in book.keys()] == [first["public"], second["public"]] and first["name"] != second["name"] and book.check() == ([one, two], []) and one.key != two.key
    hello.restart()
    assert book.key_is_yours() and hello.asked[-1] == "state"
    (book.folder / bk.KEYS).write_text(json.dumps({"keys": [second, {**first, "name": "EverydayAI own signature by hand"}]}), encoding="utf-8")
    assert not book.key_is_yours()                                           # only written in the file
    (book.folder / bk.KEYS).write_text(json.dumps({"keys": [{**first, "name": second["name"]}]}), encoding="utf-8")
    assert not book.key_is_yours()                                           # another key under the right name


def test_what_windows_refuses_is_not_written_down(book, hello):
    hello.no["create"] = hl.HelloError("You closed the Windows window", "UserCanceled")
    with pytest.raises(bk.BookError, match="closed the Windows window"):
        book.new_key()
    assert book.keys() == [] and book.check() == ([], [])
    hello.no.clear()
    book.new_key()
    hello.no["sign"] = hl.HelloError("You closed the Windows window", "UserCanceled")
    with pytest.raises(bk.BookError, match="closed the Windows window"):
        book.sign("k", "t", A)
    hello.no = {"state": hl.HelloError("no answer in time")}
    hello.restart()
    with pytest.raises(bk.BookError, match="no answer in time"):
        book.key_is_yours()
    hello.no.clear()
    hello.later()
    hello.sign = lambda name, data: hl.Answer("", hand.sign(b"something else"), 3)
    with pytest.raises(bk.BookError, match="does not fit your key"):
        book.sign("k", "t", A)
    hello.create = lambda name: hl.Answer("odd")
    with pytest.raises(bk.BookError, match="not a public key"):
        book.new_key()
    assert not (book.folder / bk.LINES).exists() and len(book.keys()) == 1


def test_a_key_that_windows_made_but_that_never_arrived_is_used_at_the_next_try(book, hello):
    make = hello.create

    def made_and_lost(name):
        make(name)
        raise hl.HelloError("Windows Hello could not be used, at reading the public half", "Stopped")
    hello.create = made_and_lost
    with pytest.raises(bk.BookError, match="reading the public half"):
        book.new_key()
    assert book.keys() == [] and len(hello.held) == 1
    hello.create = make
    hello.no["state"] = hl.HelloError("no answer in time")
    with pytest.raises(bk.BookError, match="no answer in time"):
        book.new_key()
    hello.no.clear()
    hello.asked.clear()
    key = book.new_key()
    assert hello.asked == ["state"] and list(hello.held) == [key["name"]] and book.key_is_yours() and "started" not in json.loads((book.folder / bk.KEYS).read_text(encoding="utf-8"))
    assert book.new_key()["name"] != key["name"] and len(book.keys()) == 2


def test_a_key_that_was_never_made_is_asked_for_again_under_the_same_name(book, hello):
    hello.no["create"] = hl.HelloError("You closed the Windows window", "UserCanceled")
    for _ in range(2):
        with pytest.raises(bk.BookError):
            book.new_key()
    name = json.loads((book.folder / bk.KEYS).read_text(encoding="utf-8"))["started"]
    hello.no.clear()
    assert book.new_key()["name"] == name and name.startswith(bk.KEY_NAME) and len(name) == len(bk.KEY_NAME) + 16


def test_a_signature_needs_a_real_thing(book):
    book.new_key()
    for kind, text, subject in ((" ", "t", A), ("k", " ", A), ("k", "t", ""), ("k", "t", "A" * 64), ("k", "t", A + "\n")):
        with pytest.raises(ValueError):
            book.sign(kind, text, subject)


def test_a_damaged_list_of_keys_is_left_as_it_is(book):
    book.folder.mkdir()
    for text in ("{", "[]", "{}", '{"keys": [{}]}', '{"keys": [{"public": "x", "name": "", "made": ""}]}', '{"keys": 7}', json.dumps({"keys": [{"public": hand.public(), "made": ""}]})):
        (book.folder / bk.KEYS).write_text(text, encoding="utf-8")
        for call in (book.keys, book.check, book.new_key, lambda: book.sign("k", "t", A)):
            with pytest.raises(bk.BookError, match="keys.json cannot be read"):
                call()
        assert (book.folder / bk.KEYS).read_text(encoding="utf-8") == text


def test_a_file_that_cannot_be_read_or_written_is_said(book, monkeypatch):
    book.new_key()
    (book.folder / bk.LINES).mkdir()
    with pytest.raises(bk.BookError, match="signatures.jsonl cannot be read"):
        book.check()
    (book.folder / bk.LINES).rmdir()
    monkeypatch.setattr(bk.os, "replace", lambda a, b: (_ for _ in ()).throw(PermissionError()))
    with pytest.raises(bk.BookError, match="could not be written .PermissionError"):
        book.sign("k", "t", A)


def test_one_digest_for_many_files_changes_with_each_of_them():
    files = {"a": A, "b": B}
    one = bk.digest_of(files)
    assert bk.SHA.fullmatch(one) and one == bk.digest_of({"b": B, "a": A})
    assert len({one, bk.digest_of({"a": A}), bk.digest_of({"a": B, "b": A}), bk.digest_of({"a": A, "c": B}), bk.digest_of({**files, "c": A})}) == 5


def test_the_sums_stay_the_same_or_what_was_signed_before_would_not_count_any_more():
    assert bk.digest_of({"C:\\Büro\\b.py": B, "a": A}) == bk.digest(b'[["C:\\\\B\xc3\xbcro\\\\b.py", "' + b"b" * 64 + b'"], ["a", "' + b"a" * 64 + b'"]]')
    assert bk.plain({"b": 1, "a": "é"}) == b'{"a": "\xc3\xa9", "b": 1}' and bk.sha_of(b"{") == "" == bk.sha_of(b"[]")


def test_the_folder_is_with_the_user_and_not_in_the_project():
    assert bk.default_folder({"USERPROFILE": "u"}) == Path("u/EverydayAI/signatures") and bk.default_folder({"HOME": "h"}) == Path("h/EverydayAI/signatures")


# ---- the card

@pytest.fixture
def card(book, monkeypatch):
    monkeypatch.setattr(ck, "_book", lambda: book)
    monkeypatch.setitem(ck._last, "state", "")
    return ck


def test_the_card_from_no_key_to_a_working_one(card, book, hello):
    r = card.run({})
    assert (r.status, r.severity) == ("SKIP", "HIGH") and "no signature of your own yet" in r.message and hello.asked == []
    ok, said = card.action({})
    assert ok and said == ["Windows made your key.", "S-0001 is signed, written down and checked.", "Windows waited 4 seconds for you. Your signature works."] and hello.asked == ["create", "sign"]
    r = card.run({"checks": {"own_signature": {"severity": "LOW"}}})
    assert (r.status, r.severity, r.message) == ("PASS", "LOW", "Your signature is in order (1 signed)") and r.details[0] == "S-0001 2026-01-02 03:04: A trial. It approves nothing."
    ok, said = card.action({})
    assert ok and said[0].startswith("S-0002") and hello.asked[2:] == ["sign"]


def test_the_card_shows_the_newest_signatures_first(card, book):
    book.new_key()
    for n in range(7):
        book.sign("k", f"thing {n}", A)
    assert [d[-7:] for d in card.run({}).details[:5]] == [f"thing {n}" for n in (6, 5, 4, 3, 2)] and card.run({}).details[5].startswith("7 signature(s)")


def test_windows_is_asked_once_a_day_and_when_the_key_is_another_one(card, book, hello):
    book.new_key()
    hello.asked.clear()
    hello.restart()
    for seconds, asked in ((0, 1), (1, 1), (24 * 3600 - 1, 1), (1, 2)):
        hello.now += seconds
        assert card.run({}).status == "PASS" and len(hello.asked) == asked
    book.new_key()                                                           # Windows made it a moment ago, so there is nothing to ask
    assert card.run({}).status == "PASS" and hello.asked[2:] == ["create"]


def test_the_card_when_the_key_is_gone_and_a_new_one_makes_everything_count_again(card, book, hello):
    card.action({})
    one, _ = book.sign("k", "The one from before", A)
    hello.held.clear()
    hello.later()
    r = card.run({})
    assert r.status == "WARN" and "does not have your key any more" in r.message and "keys.json" in r.remediation and r.details[0] == "S-0002 2026-01-02 03:04: The one from before" and book.signed_for("k", A) is None
    assert ck.action_steps()[0] == ("Make my signature", "now") and "The one from before" in ck.action_question() and "press Cancel" in ck.action_question() and "twice" in ck.action_question()
    with pytest.raises(bk.BookError, match="does not have the key any more with which you signed before"):
        book.sign("k", "t", A)
    hello.next = 1
    hello.no["sign"] = hl.HelloError("You closed the Windows window", "UserCanceled")
    assert card.action({}) == (False, ["You closed the Windows window."])                    # the new key is there, but it signed nothing yet
    r = card.run({})
    assert r.status == "WARN" and book.key_is_yours() and book.signed_for("k", A) is None
    hello.no.clear()
    ok, said = card.action({})
    assert ok and said[0] == "S-0003 is signed, written down and checked." and hello.asked.count("create") == 2 and ck.action_steps()[0][1] == "done" and card.run({}).status == "PASS" and book.signed_for("k", A) == one
    assert book.look().signed[-1].text == "A trial. It approves nothing. What I signed before, up to S-0002, is still mine."


def test_the_card_when_the_key_is_gone_before_anything_was_signed(card, book, hello):
    book.new_key()
    hello.held.clear()
    hello.later()
    r = card.run({})
    assert r.status == "WARN" and "does not have your key any more" in r.message


def test_the_card_says_when_a_line_is_not_what_was_signed_and_puts_it_in_order(card, book):
    card.action({})
    one, _ = book.sign("k", "t", A)
    book.sign("k", "u", B)
    text = (book.folder / bk.LINES).read_text(encoding="utf-8")
    (book.folder / bk.LINES).write_text(text.replace('\\"u\\"', '\\"v\\"'), encoding="utf-8")
    r = card.run({})
    assert r.status == "FAIL" and r.message == "1 thing(s) in your book of signatures are not as you left them" and r.details[0] == "[!] line 3 is not what you signed" and "newer copy" in r.remediation
    assert ck.action_steps() == [("Put my signatures in order", "now")] and "line 3 is not what you signed" in ck.action_question() and "once" in ck.action_question()
    ok, said = card.action({})
    assert ok and said == ["S-0003: your book of signatures is in order again. 2 line(s) stayed.", "The next scan asks you again about what does not count any more."] and ck.action_steps()[0][1] == "done"
    assert card.run({}).status == "PASS" and book.signed_for("k", A) == one and book.signed_for("k", B) is None and ck.action_steps()[0][1] == "done"


def test_the_card_says_what_windows_did_not_answer(card, book, hello, monkeypatch):
    card.action({})
    hello.restart()

    def missed():
        found = start_looking()
        assert card.run({}).status == "PASS"
        return list(found)
    assert missed() == []
    hello.no["state"] = hl.HelloError("no answer in time")
    hello.later()
    assert missed() == ["whether Windows still holds your key: it gave no answer today"]
    hello.no.clear()
    hello.later()
    log = "whether a signature is missing: Windows' own log could not be read or written"
    with monkeypatch.context() as m:
        m.setattr(hello.log, "texts", lambda: (_ for _ in ()).throw(OSError("no")))
        assert missed() == [log]                                             # not read, and the mark of a moment ago is remembered
    hello.later()
    book._clock = lambda: datetime(2026, 1, 9, tzinfo=timezone.utc)
    monkeypatch.setattr(hello.log, "add", lambda text: (_ for _ in ()).throw(OSError("no")))
    assert missed() == [log]                                                 # read, but the mark is old and Windows takes no new one


def test_the_card_when_the_approvals_cannot_be_read(card, monkeypatch):
    card.action({})
    monkeypatch.setattr(ck.approvals.ApprovalLog, "rows", lambda self: (_ for _ in ()).throw(PermissionError()))
    r = card.run({})
    assert r.status == "ERROR" and r.message.endswith("could not be checked: PermissionError")


def test_without_the_list_of_keys_nothing_counts(card, book):
    card.action({})
    (book.folder / bk.KEYS).unlink()
    assert card.run({}).status == "FAIL" and book.check()[0] == []


def test_a_signature_without_a_question_is_not_called_working(card, hello):
    hello.seconds = 0.2
    ok, said = card.action({})
    assert not ok and "it did not ask you" in said[-1] and "0.2 seconds" in said[-1]
    hello.seconds = 0.5
    assert card.action({})[0]


def test_the_card_when_windows_or_the_file_gives_no_answer(card, book, hello, monkeypatch):
    book.new_key()
    hello.no["state"] = hl.HelloError("Windows Hello gave no answer in time")
    hello.restart()
    r = card.run({})
    assert r.status == "ERROR" and "no answer in time" in r.message and card.action({}) == (False, ["Windows Hello gave no answer in time."])
    hello.no.clear()
    hello.later()
    monkeypatch.setattr(book, "signed_for", lambda *a: None)
    assert card.action({}) == (False, ["S-0001 is signed, written down and checked.", "But it was not found again in the book."])


def test_the_buttons_show_what_is_done_and_only_one_can_be_pressed(card, book, hello):
    make, later = [("Make my signature", "now"), ("Try my signature", "later")], [("Signature made", "done"), ("Try my signature", "now")]
    assert ck.action_steps() == make and "twice" in ck.action_question() and "PIN" in ck.action_question() and "still yours" not in ck.action_question()
    card.action({})
    asked = list(hello.asked)
    assert ck.action_steps() == later and "once" in ck.action_question() and "taskbar" in ck.action_question() and hello.asked == asked          # the buttons never ask Windows
    card.run({})
    asked = list(hello.asked)
    assert ck.action_steps() == later and hello.asked == asked
    (book.folder / bk.KEYS).write_text("{", encoding="utf-8")
    assert card.run({}).status == "ERROR" and ck.action_steps() == later                    # nothing new is known
    ck._last["state"] = ""
    assert ck.action_steps() == make
    assert all(sum(state == "now" for _l, state in steps) == 1 for steps in ck.STEPS.values())


def test_the_card_uses_the_book_of_this_user(monkeypatch, tmp_path):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert ck._book().folder == tmp_path / "EverydayAI" / "signatures" and ck.run({}).status == "SKIP"
