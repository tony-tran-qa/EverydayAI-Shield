"""Is there something in the clipboard that does not belong in a chat? The clipboard itself is never read here, and the values are put together so that none looks real."""
import types

import pytest
from tests.support import load_check

CONFIG = {"checks": {"clipboard_exfil": {"enabled": True, "severity": "MEDIUM"}}}
KEY, CARD = "gh" + "p_" + "A" * 32 + "WXYZ", "4111" + "1111" * 3


@pytest.fixture
def pc(monkeypatch):
    """A PC with a clipboard: `copy(text)`, `locked`, and how often it was read."""
    check = load_check("clipboard_exfil")
    pc = types.SimpleNamespace(check=check, text="", copies=1, locked=False, reads=0)

    def read():
        pc.reads += 1
        return None if pc.locked else pc.text

    def copy(text):
        pc.text, pc.copies = text, pc.copies + 1
    pc.copy, pc.run = copy, lambda: check.run(CONFIG)
    monkeypatch.setattr(check, "get_clipboard_text", read)
    monkeypatch.setattr(check, "desktop_state", types.SimpleNamespace(copies=lambda: pc.copies, locked=lambda: pc.locked))
    return pc


def test_a_key_and_a_card_are_a_warning_and_no_part_of_the_card_is_shown(pc):
    pc.copy(f"use {KEY}\npassword = Sup3rSecret99\n{CARD}")
    r = pc.run()
    said = "\n".join([r.message, *r.details, r.remediation])
    assert (r.status, r.severity, r.check_id) == ("WARN", "MEDIUM", "clipboard_exfil") and "3 pattern(s)" in r.message
    assert r.details == [f"Clipboard content length: {len(pc.text)} chars", "⚡ GitHub token (ghp_...WXYZ)", "⚡ Password", "⚡ Card number"]
    assert KEY not in said and "1111" not in said and "Sup3" not in said and "et99" not in said and "Windows key + V" in r.remediation


def test_ordinary_text_and_an_empty_clipboard_are_fine(pc):
    pc.copy("just some notes")
    r = pc.run()
    assert (r.status, r.details, r.remediation) == ("PASS", ["Clipboard content length: 15 chars"], "") and "no sensitive" in r.message
    pc.copy("")
    assert (pc.run().status, pc.run().message) == ("PASS", "Clipboard is empty")


def test_it_is_read_again_only_when_something_was_copied(pc):
    pc.copy(KEY)
    first, again = pc.run(), pc.run()
    assert pc.reads == 1 and first.status == "WARN" and first is not again
    assert (first.status, first.message, first.details, first.remediation) == (again.status, again.message, again.details, again.remediation)
    again.details.append("added later")
    assert pc.run().details == first.details
    pc.copy("text")
    assert pc.run().status == "PASS" and pc.reads == 2


def test_without_a_number_from_windows_it_is_read_each_time(pc):
    pc.copies = 0
    assert [pc.run().status, pc.run().status, pc.reads] == ["PASS", "PASS", 2]


def test_a_locked_pc_is_no_error_and_what_was_found_stays(pc):
    pc.locked = True
    r = pc.run()
    assert (r.status, pc.reads) == ("SKIP", 0) and "locked" in r.message and r.remediation == ""
    pc.locked = False
    pc.copy(KEY)
    assert pc.run().status == "WARN"
    pc.locked = True
    assert pc.run().status == "WARN" and pc.reads == 1                          # nothing new was copied


def test_locked_while_it_was_read(pc, monkeypatch):
    answers = iter([False, True])
    monkeypatch.setattr(pc.check.desktop_state, "locked", lambda: next(answers))
    monkeypatch.setattr(pc.check, "get_clipboard_text", lambda: None)
    assert pc.run().status == "SKIP"


def test_a_clipboard_that_cannot_be_read_is_an_error_and_is_tried_again(pc):
    pc.text = None
    r = pc.run()
    assert r.status == "ERROR" and "not checked" in r.message and r.details and "Scan Now" in r.remediation
    pc.text = "text"
    assert pc.run().status == "PASS"


@pytest.mark.parametrize("code, printed, text", [(0, "  copied text \n", "copied text"), (0, "", ""), (1, "", None)])
def test_an_error_code_is_not_an_empty_clipboard(monkeypatch, code, printed, text):
    asked = []
    monkeypatch.setattr("process_utils.run_program", lambda *a, **k: asked.append(k) or types.SimpleNamespace(stdout=printed, returncode=code))
    assert load_check("clipboard_exfil").get_clipboard_text() == text and [asked[0][k] for k in ("timeout", "capture_output", "text")] == [20, True, True]


def test_no_powershell_is_no_empty_clipboard(monkeypatch):
    def boom(*a, **k):
        raise OSError("no powershell")
    monkeypatch.setattr("process_utils.run_program", boom)
    assert load_check("clipboard_exfil").get_clipboard_text() is None
