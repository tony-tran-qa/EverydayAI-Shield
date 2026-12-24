"""The check and accept window on a real (transparent) Tk window: nothing is cut off at any size, and every button does what it says."""
import logging
import types

import pytest

tk = pytest.importorskip("tkinter")
import review                                                                       # noqa: E402
import review_window as rw                                                          # noqa: E402
from engine import CheckResult                                                      # noqa: E402
from tests.test_config_tab_gui import root, shield, walk                            # noqa: E402,F401  (fixtures)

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

    def build(items, size=rw.SIZE):
        out.w = rw.ReviewWindow(root, "Name", items, accept, logging.getLogger("t"), out.closed.append)
        out.w.win.attributes("-alpha", 0.0)
        out.w.win.geometry(size)
        root.update()
        return out.w
    out.build = build
    yield out
    if out.w.win.winfo_exists():
        out.w.win.destroy()


@pytest.mark.parametrize("size", ["700x480", "820x600", "1400x900"])
def test_everything_fits_and_the_text_keeps_some_room(box, size):
    w = box.build([item(1), item(2, why=review.TOGETHER)], size)
    for page in (0, 1):
        w.go(page)
        w.win.update()
        right, bottom = w.win.winfo_rootx() + w.win.winfo_width(), w.win.winfo_rooty() + w.win.winfo_height()
        for part in walk(w.win):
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


def test_opening_shows_the_reason_when_there_is_nothing_yet_and_only_one_window(root, shield, monkeypatch):     # noqa: F811
    said, runs = [], []
    monkeypatch.setattr(shield.messagebox, "showinfo", lambda *a, **k: said.append(a[1]))

    def nothing(config):
        raise review.ReviewError("Press Scan Now first.")
    app = types.SimpleNamespace(root=root, config={}, logger=logging.getLogger("t"), engine=types.SimpleNamespace(run_now=lambda: runs.append(1)))
    shield.EverydayAIShieldApp._open_review(app, "c", types.SimpleNamespace(review_items=nothing))
    assert said == ["Press Scan Now first."] and getattr(app, "_review", None) is None
    shield.EverydayAIShieldApp._open_review(app, "c", types.SimpleNamespace(review_items=lambda c: []))
    assert "nothing to accept" in said[-1] and getattr(app, "_review", None) is None
    module = types.SimpleNamespace(review_items=lambda c: [item(1)], review_accept=lambda c, i, r: True)
    shield.EverydayAIShieldApp._open_review(app, "c", module)
    first = app._review
    first.win.attributes("-alpha", 0.0)
    shield.EverydayAIShieldApp._open_review(app, "c", module)
    assert app._review is first
    first.close()
    assert runs == []                                                               # nothing accepted, no scan
    shield.EverydayAIShieldApp._open_review(app, "c", module)
    app._review.win.attributes("-alpha", 0.0)
    app._review.reason.set("mine")
    app._review.accept()
    app._review.close()
    assert runs == [1]
