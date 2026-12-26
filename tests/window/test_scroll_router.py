"""ScrollRouter: the wheel and the keys go to the canvas of the tab that is showing, only when it overflows, and not out of a text box."""
import types

import pytest

pytest.importorskip("tkinter")        # gui_widgets imports tkinter; the router itself does not need a display
from scroll_router import KEYS, ScrollRouter, in_text_box     # noqa: E402


class Canvas:
    def __init__(self, view=(0.0, 0.5)):
        self.view, self.calls = view, []

    def yview(self):
        return self.view

    def yview_scroll(self, n, unit):
        self.calls.append(("scroll", n, unit))

    def yview_moveto(self, f):
        self.calls.append(("moveto", f))


def ev(delta=0, cls=None):
    widget = types.SimpleNamespace(winfo_class=lambda: cls) if cls else None
    return types.SimpleNamespace(delta=delta, widget=widget)


def router(active, **canvases):
    r = ScrollRouter(lambda: active[0])
    for name, c in canvases.items():
        r.register(name, c)
    return r


def test_the_wheel_scrolls_only_the_canvas_of_the_tab_that_is_showing():
    active = ["Dashboard"]
    dash, conf = Canvas(), Canvas()
    r = router(active, Dashboard=dash, Configure=conf)
    r.on_wheel(ev(-120))
    assert dash.calls == [("scroll", 1, "units")] and conf.calls == []
    active[0] = "Configure"
    r.on_wheel(ev(120))
    assert conf.calls == [("scroll", -1, "units")] and len(dash.calls) == 1


def test_nothing_happens_when_the_list_fits_or_the_tab_has_no_canvas():
    active = ["Configure"]
    fits, r = Canvas((0.0, 1.0)), None
    r = router(active, Configure=fits)
    r.on_wheel(ev(-120)); r.on_key(1, "units")(ev()); r.on_jump(1.0)(ev())
    assert fits.calls == []
    active[0] = "Live Log"
    r.on_wheel(ev(-120))
    assert fits.calls == []
    active[0] = None
    r.on_wheel(ev(-120))
    assert fits.calls == []


def test_a_canvas_that_cannot_report_its_view_is_ignored():
    class Broken(Canvas):
        def yview(self):
            raise RuntimeError("gone")
    r = router(["Configure"], Configure=Broken())
    r.on_wheel(ev(-120))


def test_scrolled_down_still_counts_as_overflowing():
    c = Canvas((0.4, 1.0))
    router(["Configure"], Configure=c).on_wheel(ev(120))
    assert c.calls == [("scroll", -1, "units")]


@pytest.mark.parametrize("cls", ["Entry", "TEntry", "Spinbox", "TSpinbox", "Text", "TCombobox"])
def test_keys_belong_to_a_text_box_or_spin_box(cls):
    c = Canvas()
    r = router(["Configure"], Configure=c)
    r.on_key(1, "units")(ev(cls=cls)); r.on_jump(0.0)(ev(cls=cls))
    assert c.calls == []
    r.on_key(1, "units")(ev(cls="Canvas")); r.on_jump(1.0)(ev(cls="Frame"))
    assert c.calls == [("scroll", 1, "units"), ("moveto", 1.0)]


def test_a_key_event_without_a_widget_still_scrolls_and_the_wheel_works_over_a_text_box():
    c = Canvas()
    r = router(["Configure"], Configure=c)
    assert in_text_box(types.SimpleNamespace()) is False
    r.on_key(-1, "pages")(types.SimpleNamespace())
    r.on_wheel(ev(-120, cls="Spinbox"))
    assert c.calls == [("scroll", -1, "pages"), ("scroll", 1, "units")]


def test_install_makes_every_window_wide_binding_once():
    seen = {}
    widget = types.SimpleNamespace(bind_all=lambda seq, fn: seen.__setitem__(seq, fn))
    ScrollRouter(lambda: "Dashboard").install(widget)
    assert set(seen) == {"<MouseWheel>", "<Home>", "<End>"} | {k[0] for k in KEYS}
