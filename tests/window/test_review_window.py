"""The check and accept window on a real (transparent) Tk window: nothing is cut off at any size, and every button does what it says."""
import logging
import threading
import time
import types

import pytest

tk = pytest.importorskip("tkinter")
import review                                                                       # noqa: E402
import review_window as rw                                                          # noqa: E402
from engine import CheckResult                                                      # noqa: E402
from tests.support.window import walk

LONG = "a long command with many words " * 400


def item(n, why="", text=LONG):
    return review.Item(f"S16|{n}", f"Finding number {n} " + "with a long title " * 9, (("Rule", "S16"), ("Often harmless", "words " * 60)), text, "It is not reported again.", why)


@pytest.fixture
def box(root):                                                                      # noqa: F811
    out = types.SimpleNamespace(accepted=[], closed=[], error=None)

    def accept(it, reason):
        if out.error:
            raise review.ReviewError(out.error)
        out.accepted.append((it.key, reason))
        return True

    def build(items, size=rw.SIZE, refuse=None):
        out.w = rw.ReviewWindow(root, "Name", items, accept, logging.getLogger("t"), out.closed.append, refuse)
        out.w.win.attributes("-alpha", 0.0)
        out.w.win.geometry(size)
        root.update()
        return out.w
    out.build = build
    yield out
    if out.w.win.winfo_exists():
        out.w.win.destroy()


@pytest.mark.parametrize("refuse", [None, lambda it, reason: True])
@pytest.mark.parametrize("size", ["700x480", "820x600", "1400x900"])
def test_everything_fits_and_the_text_keeps_some_room(box, size, refuse):
    w = box.build([item(1), item(2, why=review.TOGETHER)], size, refuse)
    assert bool(w.refuse_btn.winfo_manager()) == bool(refuse)
    for page in (0, 1):
        w.go(page)
        w.win.update()
        right, bottom = w.win.winfo_rootx() + w.win.winfo_width(), w.win.winfo_rooty() + w.win.winfo_height()
        for part in walk(w.win):
            if part is w.refuse_btn and not refuse:                                    # made, but not shown
                continue
            if part.winfo_class() in ("Label", "Entry", "Text") or type(part).__name__ == "RoundButton":
                assert part.winfo_rootx() + part.winfo_width() <= right and part.winfo_rooty() + part.winfo_height() <= bottom, str(part)
            if part.winfo_class() == "Label" or type(part).__name__ == "RoundButton":
                assert part.winfo_height() >= part.winfo_reqheight() - 1 and part.winfo_width() >= part.winfo_reqwidth() - 1, part.cget("text")
        assert w.text.winfo_height() >= 60


def test_accepting_goes_to_the_next_open_page_and_tells_the_app_once(box):
    w = box.build([item(1), item(2, why=review.STATE), item(3)])
    assert w.back_btn.cget("state") == "disabled" and w.next_btn.cget("state") == "normal"
    w.reason.set("mine")
    w.accept_btn.invoke()
    assert box.accepted == [("S16|1", "mine")] and w.at == 2 and "1 more" in w.said.cget("text") and w.reason.get() == ""
    w.go(-1)
    assert w.accept_btn.cget("state") == "disabled" and w.entry.cget("state") == "disabled" and w.note.cget("text") == review.STATE
    w.reason.set("x")
    w.accept()
    w.go(-1)
    w.accept()
    assert len(box.accepted) == 1 and "Accepted" in w.place.cget("text")            # neither a state nor the same one again
    w.go(5)
    w.reason.set("also mine")
    w.accept()
    assert "last one" in w.said.cget("text") and w.next_btn.cget("state") == "disabled"
    w.close()
    w.close()
    assert box.closed == [2]


def test_a_refusal_is_shown_and_nothing_counts_as_accepted(box):
    w = box.build([item(1)])
    box.error = "Type a reason first."
    w.accept()
    assert w.said.cget("text") == "Type a reason first." and w.count == 0 and not w.done
    w.copy()
    assert w.win.clipboard_get() == LONG and w.text.get("1.0", "end-1c") == LONG
    w.close()
    assert box.closed == [0]


def test_no_findings_is_an_empty_page(box):
    w = box.build([])
    w.accept()
    assert w.place.cget("text") == "Nothing to check" and w.accept_btn.cget("state") == "disabled" and w.copy_btn.cget("state") == "disabled"


@pytest.mark.parametrize("status, first, offers, shown", [("FAIL", False, True, 1), ("WARN", False, True, 1), ("PASS", False, True, 0), ("ERROR", False, True, 0),
                                                          ("FAIL", True, True, 0), ("FAIL", False, False, 0)])
def test_only_a_card_with_something_to_accept_has_the_button(root, shield, status, first, offers, shown):       # noqa: F811
    module = types.SimpleNamespace(review_items=lambda c: []) if offers else types.SimpleNamespace()
    opened = []
    app = types.SimpleNamespace(engine=types.SimpleNamespace(registry=types.SimpleNamespace(_checks={"c": module})), _first_scan=first, _open_review=lambda *a: opened.append(a))
    body = tk.Frame(root)
    shield.review_button(app, body, CheckResult("c", status, "HIGH", "m", []))
    found = [w for w in walk(body) if type(w).__name__ == "RoundButton"]
    assert len(found) == shown
    if found:
        found[0].invoke()
        assert opened == [("c", module)]


def test_a_check_can_have_the_button_on_a_green_card_with_its_own_text(root, shield):                            # noqa: F811
    module = types.SimpleNamespace(review_items=lambda c: [], REVIEW_ALWAYS="Look at the changes...")
    app = types.SimpleNamespace(engine=types.SimpleNamespace(registry=types.SimpleNamespace(_checks={"c": module})), _first_scan=False)
    for status, shown in (("PASS", 1), ("WARN", 1), ("ERROR", 0), ("SKIP", 0)):
        body = tk.Frame(root)
        shield.review_button(app, body, CheckResult("c", status, "LOW", "m", []))
        assert len([w for w in walk(body) if type(w).__name__ == "RoundButton"]) == shown, status


def test_a_check_can_name_the_button_or_have_none(root, shield):                                                  # noqa: F811
    for label, shown in (("Leave one out...", ["Leave one out..."]), ("", []), ("Check and accept...", ["Check and accept..."])):
        module = types.SimpleNamespace(review_items=lambda c: [], review_label=lambda said=label: said)
        app = types.SimpleNamespace(engine=types.SimpleNamespace(registry=types.SimpleNamespace(_checks={"c": module})), _first_scan=False)
        body = tk.Frame(root)
        shield.review_button(app, body, CheckResult("c", "WARN", "LOW", "m", []))
        assert [w.cget("text") for w in walk(body) if type(w).__name__ == "RoundButton"] == shown


def test_opening_shows_the_reason_when_there_is_nothing_yet_and_only_one_window(root, shield, monkeypatch):     # noqa: F811
    said, runs = [], []
    monkeypatch.setattr(shield.messagebox, "showinfo", lambda *a, **k: said.append(a[1]))

    def nothing(config):
        raise review.ReviewError("Press Scan Now first.")
    app = object.__new__(shield.EverydayAIShieldApp)                                 # the real class: a stand-in hid that a method had the window's name
    app.root, app.config, app.logger, app.engine = root, {}, logging.getLogger("t"), types.SimpleNamespace(run_now=lambda changed=False: runs.append(1))
    shield.EverydayAIShieldApp._open_review(app, "c", types.SimpleNamespace(review_items=nothing))
    assert said == ["Press Scan Now first."] and getattr(app, "_review_window", None) is None
    shield.EverydayAIShieldApp._open_review(app, "c", types.SimpleNamespace(review_items=lambda c: []))
    assert "nothing to accept" in said[-1] and getattr(app, "_review_window", None) is None
    module = types.SimpleNamespace(review_items=lambda c: [item(1)], review_accept=lambda c, i, r: True)
    shield.EverydayAIShieldApp._open_review(app, "c", module)
    first = app._review_window
    first.win.attributes("-alpha", 0.0)
    shield.EverydayAIShieldApp._open_review(app, "c", module)
    assert app._review_window is first
    first.close()
    assert runs == []                                                               # nothing accepted, no scan
    shield.EverydayAIShieldApp._open_review(app, "c", module)
    app._review_window.win.attributes("-alpha", 0.0)
    app._review_window.reason.set("mine")
    app._review_window.accept()
    app._review_window.close()
    assert runs == [1]


# ---- the second button, and other words

def test_leaving_out_needs_a_reason_and_works_where_accepting_does_not(root):                                   # noqa: F811
    left = []

    def refuse(it, reason):
        if not reason:
            raise review.ReviewError("Type a reason first.")
        left.append((it.key, reason))
        return True
    both = review.Item("a", "A", (), "text", "it is on", "", "it is off")
    only = review.Item("b", "B", (), "text", "", "This one is on.", "it is off")
    never = review.Item("c", "C", (), "text", "", "Nothing to do.")
    w = rw.ReviewWindow(root, "N", [both, only, never], lambda i, r: True, logging.getLogger("t"), lambda n: left.append(n), refuse,
                        {"accept": "Switch on", "refuse": "Leave out", "ask": "A draft."})
    w.win.attributes("-alpha", 0.0)
    w.win.update()
    assert w.accept_btn.cget("text") == "Switch on" and w.note.cget("text") == "A draft.\nSwitch on: it is on"
    w.accept_btn.invoke()                                                           # no reason needed here: the check decides that
    assert w.at == 1 and "Switch on: done. 1 more" in w.said.cget("text")
    assert w.accept_btn.cget("state") == "disabled" and w.refuse_btn.cget("state") == "normal" and w.entry.cget("state") == "normal"
    w.refuse_btn.invoke()
    assert w.said.cget("text") == "Type a reason first." and w.count == 1
    w.reason.set("not mine")
    w.refuse_btn.invoke()
    assert left == [("b", "not mine")] and "last one" in w.said.cget("text")
    w.go(5)
    assert w.refuse_btn.cget("state") == "disabled" and w.entry.cget("state") == "disabled"
    w.refuse()
    w.go(-5)
    w.refuse()                                                                      # decided already
    w.close()
    assert left == [("b", "not mine"), 2]


def test_without_a_refuse_there_is_no_second_button(box):
    w = box.build([item(1)])
    assert not w.refuse_btn.winfo_manager()


@pytest.mark.parametrize("waits, label, face", [(2, "Sign my tasks...", "reviewed_bg"), (0, "See what I signed...", "btn_sec_bg")])
def test_the_button_only_asks_for_something_when_something_waits(root, shield, waits, label, face):          # noqa: F811
    pressed = []
    module = types.SimpleNamespace(ACTION="Sign my tasks...", waiting=lambda: waits)
    app = types.SimpleNamespace(root=root, _actions={}, _run_action=lambda *a: pressed.append(a), engine=types.SimpleNamespace(registry=types.SimpleNamespace(_checks={"c": module})))
    body = tk.Frame(root)
    shield.action_button(app, body, CheckResult("c", "PASS", "HIGH", "m", []))
    button, = [w for w in walk(body) if type(w).__name__ == "RoundButton"]
    assert button.cget("text") == label and button.cget("bg") == shield.COLORS[face]
    button.invoke()
    assert len(pressed) == 1


def test_steps_that_are_done_are_ticked_and_one_can_be_pressed(root, shield, monkeypatch):                    # noqa: F811
    asked = []
    monkeypatch.setattr(shield.messagebox, "askokcancel", lambda *a, **k: asked.append(a[1]))
    module = types.SimpleNamespace(ACTION="Make", action_question=lambda: "Which?", action_steps=lambda: [("Made", "done"), ("Try", "now"), ("Then", "later")], action=None)
    app = types.SimpleNamespace(root=root, _actions={}, engine=types.SimpleNamespace(registry=types.SimpleNamespace(_checks={"c": module})))
    app._run_action = lambda *a: shield.EverydayAIShieldApp._run_action(app, *a)

    def buttons():
        body = tk.Frame(root)
        body.pack()
        shield.action_button(app, body, CheckResult("c", "PASS", "HIGH", "m", []))
        root.update()
        return [w for w in walk(body) if type(w).__name__ == "RoundButton"]
    done, now, later = buttons()
    assert [(b.cget("text"), b.cget("state")) for b in (done, now, later)] == [("\u2713 Made", "disabled"), ("Try", "normal"), ("Then", "disabled")]
    assert done._face_colors()[1] == shield.badge_colors("PASS")[2] != later._face_colors()[1]
    done.invoke()
    later.invoke()
    assert asked == []
    now.invoke()
    assert asked == ["Which?"]
    for odd in (lambda: 1 / 0, lambda: [("a", "done")], lambda: None):                 # then the one button is there as before
        module.action_steps = odd
        assert [(b.cget("text"), b.cget("state")) for b in buttons()] == [("Make", "normal")]
    app._actions["c"] = {}
    assert [b.cget("state") for b in buttons()] == ["disabled"]


def test_the_button_of_a_check_asks_first_works_once_and_shows_the_result(root, shield, monkeypatch):           # noqa: F811
    said, asked, runs, answer = [], [], [], [False]
    monkeypatch.setattr(shield.messagebox, "askokcancel", lambda *a, **k: asked.append(a[1]) or answer[0])
    monkeypatch.setattr(shield.messagebox, "showinfo", lambda *a, **k: (scanned.append("scan" in runs), said.append(("info", a[1]))))
    monkeypatch.setattr(shield.messagebox, "showwarning", lambda *a, **k: said.append(("warning", a[1])))
    scanned: list = []
    go = threading.Event()
    module = types.SimpleNamespace(ACTION="Do it now", ACTION_QUESTION="Sure?", action=lambda config: (go.wait(10), (True, ["one", "two"]))[1])
    app = types.SimpleNamespace(root=root, config={}, logger=logging.getLogger("t"), _actions={}, _render_cards=lambda r: runs.append("draw"), _results=lambda: [],
                                engine=types.SimpleNamespace(run_now=lambda changed=False: runs.append("scan"), registry=types.SimpleNamespace(_checks={"c": module})))
    app._wait_for_action = lambda *a: shield.EverydayAIShieldApp._wait_for_action(app, *a)
    app._run_action = lambda *a: shield.EverydayAIShieldApp._run_action(app, *a)

    def button():
        body = tk.Frame(root)
        shield.action_button(app, body, CheckResult("c", "PASS", "HIGH", "m", []))
        return next(w for w in walk(body) if type(w).__name__ == "RoundButton")

    def until(ready):
        for _ in range(200):
            root.update()
            if ready():
                return True
            time.sleep(0.02)
        return False
    button().invoke()
    assert asked == ["Sure?"] and not app._actions and not runs
    answer[0] = True
    button().invoke()
    assert app._actions and button().cget("state") == "disabled" and "Working" in button().cget("text")
    app._run_action("c", module)
    assert len(asked) == 2                                                          # not twice at the same time
    go.set()
    assert until(lambda: said) and said == [("info", "one\ntwo")] and scanned == [True] and not app._actions      # the new scan does not wait for the click on OK

    def broken(config):
        raise ValueError
    module.action = broken
    button().invoke()
    assert until(lambda: len(said) == 2) and said[1] == ("warning", "It stopped with ValueError.")
    body = tk.Frame(root)
    module.ACTION = None
    shield.action_button(app, body, CheckResult("c", "PASS", "HIGH", "m", []))
    assert not walk(body) or not [w for w in walk(body) if type(w).__name__ == "RoundButton"]
