"""The window for all signatures on a real (transparent) Tk window: nothing is cut off, and its buttons stay in sight at every size. What the buttons do: tests/support/window_audit.py and tests/signing/test_to_sign.py."""
import logging
import types

import pytest

tk = pytest.importorskip("tkinter")
import sign_window as sw                                                            # noqa: E402
from tests.support.window import walk                                               # noqa: E402

LONG = "A task with a very long name, and a folder that is just as long: " + "C:\\Some folder\\" * 9
WAITS = [(f"k{n}", (LONG if n % 3 == 0 else f"line {n}") + "\n\n" + "What to read before it is signed. " * 30) for n in range(14)]


@pytest.fixture
def window(root, shield, monkeypatch):                                              # noqa: F811
    monkeypatch.setattr(sw, "beside", lambda win, work, done: done(work(), None))
    shield.ttk.Style().theme_use("clam")

    def build(size, waits=WAITS):
        check = types.SimpleNamespace(SIGNS="Things of a check", sign_choices=lambda config: waits, part=None, signed=None, waiting=lambda: len(waits), confirms=lambda key: key == "k1", refuse=None,
                                      in_force=lambda config: [("old", "old one")])
        w = sw.SignWindow(root, {"check": check}, {}, logging.getLogger("t"), lambda changed: None, shield.style_scrollbar(shield.ttk.Style()))
        w.win.attributes("-alpha", 0.0)
        w.win.geometry(size + "+0+0")
        w.win.update()
        return w
    made = []
    yield lambda *a, **k: made.append(build(*a, **k)) or made[-1]
    for w in made:
        w.close()


@pytest.mark.parametrize("size", [sw.SIZE, "{}x{}".format(*sw.SMALLEST), "1500x900"])
def test_nothing_is_cut_off_and_the_buttons_stay_in_sight(window, size):
    w = window(size)
    right, bottom = w.win.winfo_rootx() + w.win.winfo_width(), w.win.winfo_rooty() + w.win.winfo_height()
    for b in (w.sign_btn, w.tick_btn, w.no_btn, w.back_btn, *(x for x in walk(w.win) if type(x).__name__ == "RoundButton")):
        assert b.winfo_width() >= b.winfo_reqwidth() - 1 and b.winfo_rootx() + b.winfo_width() <= right and b.winfo_rooty() + b.winfo_height() <= bottom, b.cget("text")
    assert w.canvas.winfo_height() >= 90 and w.text.winfo_height() >= 100                      # room for some lines and for the text
    for x in walk(w.rows):
        if x.winfo_class() == "Label":
            assert x.winfo_height() >= x.winfo_reqheight() - 1, x.cget("text")
    assert w.rows.winfo_width() <= w.canvas.winfo_width()


def test_the_list_scrolls_with_the_wheel_and_keeps_its_place_after_a_tick(window):
    w = window(sw.SIZE)
    w._wheel(types.SimpleNamespace(widget=w.rows, delta=-120)), w._wheel(types.SimpleNamespace(widget=w.rows, delta=-120))
    w.win.update()
    before = w.canvas.canvasy(0)
    assert before > 0
    row = [r for r in walk(w.rows) if r.winfo_class() == "Frame" and r.bind("<space>")][6]
    row.focus_force()
    row.event_generate("<space>")
    w.win.update()
    assert w.canvas.canvasy(0) == before and w.sign_btn.cget("text") == "Sign the 2 ticked..."


def test_an_empty_list_says_so(window):
    w = window(sw.SIZE, waits=[])
    assert w.place.cget("text") == "Nothing waits for your signature" and w.sign_btn.cget("state") == "disabled" == w.tick_btn.cget("state") and w.note.cget("text") == "" and w.text.get("1.0", "end").strip() == ""
