"""own_signature/windows.py: what only Windows can say. Does it hold this key, and what stands in its own log?"""
import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from own_signature import windows as win
from own_signature.hello import HelloError
from tests.support import signing_stand_in as hand

KEY = {"name": "mine", "public": hand.public(), "made": ""}
OTHER = {"name": "mine", "public": hand.public(1), "made": ""}
DAY = 24 * 3600


@pytest.fixture
def pc():
    box = hand.StandIn()
    box.held["mine"] = 0
    return box


# ---- the key

def test_only_a_key_that_windows_has_under_this_name_is_held(pc):
    assert pc.known(KEY) is None and pc.holds(KEY) is True and pc.known(KEY) is True
    assert pc.holds(OTHER) is False and pc.known(OTHER) is False and pc.holds({**KEY, "name": "another"}) is False and pc.silent == ""


def test_a_yes_counts_for_a_day_and_a_no_for_five_minutes(pc):
    for seconds, asked in ((0, 1), (DAY, 1), (1, 2)):
        pc.now += seconds
        assert pc.holds(KEY) and pc.asked.count("state") == asked
    pc.held.clear()
    assert pc.holds(KEY)                                                     # nobody asked again yet
    pc.now += DAY + 1
    assert not pc.holds(KEY)
    asked = pc.asked.count("state")
    for seconds, more in ((win.AGAIN, 0), (1, 1)):
        pc.now += seconds
        assert not pc.holds(KEY) and pc.asked.count("state") == asked + more


def test_no_answer_is_no_yes_and_is_asked_again_after_five_minutes(pc):
    pc.no["state"] = HelloError("no answer in time")
    for _ in range(3):
        with pytest.raises(HelloError, match="no answer in time"):
            pc.holds(KEY)
    assert pc.asked.count("state") == 1 and pc.known(KEY) is None and pc.silent == "no answer in time"
    pc.no.clear()
    pc.now += win.AGAIN + 1
    assert pc.holds(KEY) and pc.silent == ""


def test_a_yes_stays_when_windows_is_silent_later_and_that_is_said(pc):
    assert pc.holds(KEY)
    pc.no["state"] = HelloError("no answer in time")
    pc.now += DAY + 1
    assert pc.holds(KEY) and pc.silent == "no answer in time" and pc.asked.count("state") == 2
    pc.now += win.AGAIN
    assert pc.holds(KEY) and pc.asked.count("state") == 2
    pc.now += 1
    assert pc.holds(KEY) and pc.asked.count("state") == 3
    pc.no.clear()
    pc.now += win.AGAIN + 1
    assert pc.holds(KEY) and pc.silent == "" and pc.asked.count("state") == 4


def test_a_key_that_was_just_made_is_not_asked_about(pc):
    pc.next = 1
    answer = pc.create("new")
    assert pc.holds({"name": "new", "public": answer.public}) and "state" not in pc.asked


# ---- the second place

def test_marks_come_back_the_newest_first_and_odd_lines_are_left_out(pc):
    pc.log.lines[:] = [win.HEAD + '{"a": "2"}', "somebody else", win.HEAD + "{", win.HEAD + "[]", win.HEAD + '{"a": 7}', win.HEAD + "[" * 100000, '{"a": "without the words in front"}', "x" + win.HEAD + '{"a": "x"}', win.HEAD + '{"a": "1"}']
    assert pc.marks() == [{"a": "2"}, {"a": "1"}]


def test_the_log_is_read_every_ten_minutes_and_a_new_mark_is_there_at_once(pc):
    assert pc.marks() == []
    pc.mark(kind="k", what="é")
    assert pc.marks() == [{"kind": "k", "what": "é"}] and pc.log.lines == ['EverydayAI signature mark 1 {"kind": "k", "what": "\\u00e9"}']
    pc.log.lines.insert(0, win.HEAD + '{"by": "another program"}')
    pc.now += win.LOG_FOR
    assert len(pc.marks()) == 1
    pc.now += 1
    assert len(pc.marks()) == 2 and pc.unread == ""


def test_a_log_that_cannot_be_read_is_said_and_what_was_read_before_stays(pc):
    pc.mark(a="1")
    pc.log.no = OSError("Windows did not show its log")
    assert pc.marks() == [{"a": "1"}] and pc.unread == "Windows did not show its log"
    with pytest.raises(OSError):
        pc.mark(a="2")
    assert pc.marks() == [{"a": "1"}]
    pc.log.no = None
    pc.later()
    assert pc.marks() == [{"a": "1"}] and pc.unread == ""


def test_one_for_the_whole_program():
    assert (win.DAY, win.AGAIN, win.LOG_FOR) == (24 * 3600, 300, 600)
    assert isinstance(win.SHARED, win.Windows) and isinstance(win.Windows().log, win.EventLog) and isinstance(win.Windows().hello, win.Hello)


# ---- the log of Windows itself

class Api:
    """The three calls into Windows, written down."""

    def __init__(self, source=7, taken=1):
        self.calls = []
        self.RegisterEventSourceW = lambda *a: self.calls.append(("open", a[0], a[1].value)) or source
        self.RegisterEventSourceW.restype = None
        self.ReportEventW = lambda *a: self.calls.append(("write", a[0].value, a[1:7], list(a[7]))) or taken
        self.DeregisterEventSource = lambda s: self.calls.append(("close", s.value))


def test_a_line_is_added_under_the_name_of_shield():
    api = Api()
    win.EventLog(api=api).add("text")
    assert api.calls == [("open", None, "EverydayAI-Shield"), ("write", 7, (4, 0, 4710, None, 1, 0), ["text"]), ("close", 7)]


def test_when_windows_does_not_take_it():
    api = Api(source=0)
    with pytest.raises(OSError, match="did not open"):
        win.EventLog(api=api).add("text")
    assert len(api.calls) == 1
    api = Api(taken=0)
    with pytest.raises(OSError, match="did not write"):
        win.EventLog(api=api).add("text")
    assert api.calls[-1] == ("close", 7)
    if os.name != "nt":
        with pytest.raises(OSError, match="part of Windows"):
            win.EventLog().add("text")


def event(text):
    return f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='EverydayAI-Shield'/></System><EventData><Data>{text}</Data></EventData></Event>"


def shown(out="", code=0, calls=None):
    def run(cmd, **k):
        (calls if calls is not None else []).append((cmd, k))
        if isinstance(out, Exception):
            raise out
        return SimpleNamespace(stdout=out, returncode=code)
    return win.EventLog(run)


def test_what_stands_there_is_read_with_windows_own_tool(monkeypatch):
    monkeypatch.setenv("SystemRoot", "W")
    calls = []
    assert shown(event("two &amp; more") + "\r\n" + event("one") + event(""), calls=calls).texts() == ["two & more", "one", ""]
    cmd, k = calls[0]
    assert cmd[0] == os.path.join("W", "System32", "wevtutil.exe") and cmd[1:3] == ["qe", "Application"] and "@Name='EverydayAI-Shield'" in cmd[3] and "EventID=4710" in cmd[3] and cmd[4:] == ["/c:1000", "/rd:true", "/f:xml"] and (k["timeout"], k["capture_output"], k["encoding"]) == (20, True, "utf-8")
    assert shown("").texts() == [] and shown("<?xml version='1.0'?>" + event("a")).texts() == ["a"]
    monkeypatch.delenv("SystemRoot")
    shown("", calls=calls).texts()
    assert calls[1][0][0].startswith("C:\\Windows")


@pytest.mark.parametrize("out, code", [("", 5), ("<Event>", 0), (subprocess.TimeoutExpired("x", 1), 0), (PermissionError(), 0)])
def test_when_windows_does_not_show_it(out, code):
    with pytest.raises(OSError):
        shown(out, code).texts()


@pytest.mark.real_windows
@pytest.mark.skipif(os.name != "nt", reason="reads the real log of Windows; it writes nothing")
def test_the_real_windows_shows_its_log():
    assert all(isinstance(t, str) for t in win.EventLog().texts())


def test_a_mark_is_small_and_holds_nothing_of_what_was_signed(pc, tmp_path):
    from own_signature.book import Book
    book = Book(tmp_path, pc)
    book.new_key()
    book.sign("chats", "My chat may delete inside C:\\Secret", things={"My chat": "a" * 64}, data={"My chat": {"delete": ["C:\\Secret"]}})
    book.end("chats", "My chat", "a" * 64)
    assert len(pc.log.lines) == 2 and all(len(t) < 1300 and not any(w in t for w in ("Secret", "My chat", "chats", "a" * 64)) for t in pc.log.lines)
    assert set(json.loads(pc.log.lines[1].removeprefix(win.HEAD))) == {"kind", "number", "when", "at", "name", "public", "sha", "signature"}
