"""Dashboard view on a real Tk (invisible window): status groups, the filter drop-down, folding, and the layout at several widths.

The real header, view bar, alert list and group headers are built on a small stand-in app that borrows the real methods. The menu is
used with menu.invoke(): a real tk_popup would wait for a click."""
import importlib.util
import logging
import types
from pathlib import Path

import pytest

import dashboard_view as dv
from engine import CheckResult

tk = pytest.importorskip("tkinter")
ROOT = Path(__file__).resolve().parent.parent

METHODS = ("_render_acknowledge", "_render_history", "_update_ack_all", "_scroll_router", "_build_view_bar", "_rebuild_filter_menu",
           "_on_dash_filter", "_toggle_group", "_results", "_render_cards", "_render_card", "_render_group_header")


@pytest.fixture(scope="module")
def shield():
    spec = importlib.util.spec_from_file_location("shield_gui_dashview", ROOT / "everydayai-shield.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def root():
    try:
        r = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"no display available: {exc}")
    r.attributes("-alpha", 0.0)
    r.geometry("+0+0")
    yield r
    r.destroy()


def R(cid, status, sev="MEDIUM"):
    return CheckResult(cid, status, sev, f"{cid} message that is long enough to wrap when the window is narrow " * 3, ["detail"], "fix")


RESULTS = [R("a_fail", "FAIL", "HIGH"), R("b_error", "ERROR"), R("c_risk", "WARN-RISK", "HIGH"), R("d_warn", "WARN"), R("e_warn", "WARN", "HIGH"),
           R("f_pass", "PASS", "LOW"), R("g_pass", "PASS", "LOW"), R("h_skip", "SKIP", "LOW")]


@pytest.fixture
def app(shield, root, tmp_path, monkeypatch):
    monkeypatch.setattr(shield, "CONFIG_PATH", tmp_path / "config.json")
    a = types.SimpleNamespace(
        root=root, config={}, logger=logging.getLogger("test-dashboard-view-gui"), check_cards={}, run_scan_now=lambda: None,
        _acknowledge_all=lambda: None, dash_frame=tk.Frame(root),
        status_bar_lbl=tk.Label(root), tray=None,
        engine=types.SimpleNamespace(registry=types.SimpleNamespace(_checks={}), history=None, last_results=list(RESULTS),
                                     last_scan_time="now"))
    a.cards_frame = None
    cls = shield.EverydayAIShieldApp
    for name in METHODS:
        setattr(a, name, types.MethodType(getattr(cls, name), a))
    cls._build_header(a)
    a.dash_frame.pack(fill="both", expand=True)
    cls._build_dashboard_tab(a)
    a._active_tab = "Dashboard"
    return a


def walk(w):
    yield w
    for c in w.winfo_children():
        yield from walk(c)


def headers(app):
    out = []
    for k in app.cards_frame.pack_slaves():
        badges = [w for w in k.winfo_children() if w.winfo_class() == "Canvas"]
        if k.winfo_class() == "Frame" and badges and k not in app.check_cards.values():
            labels = [w.cget("text") for w in k.winfo_children() if w.winfo_class() == "Label"]
            out.append((badges[0].cget("text"), labels[0], labels[1], k))
    return out


def size(root, w, h):
    root.geometry(f"{w}x{h}")
    root.update()


def test_default_view_folds_pass_and_skip_and_lists_groups_worst_first(app, root):
    size(root, 1020, 700)
    app._render_cards(app.engine.last_results)
    root.update()
    assert [(s, a, c) for s, a, c, _ in headers(app)] == [("FAIL", "▾", "1 check"), ("ERROR", "▾", "1 check"), ("WARN-RISK", "▾", "1 check"),
                                                           ("WARN", "▾", "2 checks"), ("PASS", "▸", "2 checks"), ("SKIP", "▸", "1 check")]
    assert set(app.check_cards) == {"a_fail", "b_error", "c_risk", "d_warn", "e_warn"}
    assert app.dash_summary.cget("text") == "8 checks: 1 FAIL, 1 ERROR, 1 WARN-RISK, 2 WARN, 2 PASS, 1 SKIP"


def test_the_filter_starts_on_show_all_and_shows_its_value(app):
    assert app._dash_filter.get() == "Show All"
    assert app._dash_dropdown.cget("text") == "Show All"


def test_a_saved_filter_is_restored_and_a_choice_is_saved(shield, root, tmp_path, monkeypatch):
    import json
    monkeypatch.setattr(shield, "CONFIG_PATH", tmp_path / "config.json")
    a = types.SimpleNamespace(
        root=root, config={"dashboard_view": {"filter": "WARN"}}, logger=logging.getLogger("test-dashboard-view-gui"), check_cards={},
        run_scan_now=lambda: None, _acknowledge_all=lambda: None, dash_frame=tk.Frame(root), status_bar_lbl=tk.Label(root), tray=None,
        engine=types.SimpleNamespace(registry=types.SimpleNamespace(_checks={}), history=None, last_results=list(RESULTS), last_scan_time="now"))
    for name in METHODS:
        setattr(a, name, types.MethodType(getattr(shield.EverydayAIShieldApp, name), a))
    shield.EverydayAIShieldApp._build_header(a)
    a.dash_frame.pack(fill="both", expand=True)
    shield.EverydayAIShieldApp._build_dashboard_tab(a)
    assert a._dash_filter.get() == "WARN" and a._dash_dropdown.cget("text") == "WARN"
    a._render_cards(a.engine.last_results)
    root.update()
    assert set(a.check_cards) == {"d_warn", "e_warn"} and a.dash_summary.cget("text").endswith("filter: WARN, 2 shown")
    a._dash_menu.invoke(0)
    assert json.loads((tmp_path / "config.local.json").read_text(encoding="utf-8")) == {"dashboard_view": {"filter": "Show All"}}


@pytest.mark.parametrize("width,height", [(800, 560), (1020, 700), (1400, 900), (2000, 1000)])
def test_bar_headers_and_rows_fit_at_every_width(app, root, width, height):
    size(root, width, height)
    app._dash_collapsed = []
    app._render_cards(app.engine.last_results)
    root.update()
    canvas_w = app._dash_canvas.winfo_width()
    bar = app._dash_dropdown.master
    assert bar.winfo_width() >= width - 4 or bar.winfo_width() == root.winfo_width()
    dd, summary = app._dash_dropdown, app.dash_summary
    # the drop-down and the summary sit in one row and never overlap or leave the bar
    assert dd.winfo_x() + dd.winfo_width() <= summary.winfo_x(), (dd.winfo_x(), dd.winfo_width(), summary.winfo_x())
    assert summary.winfo_x() + summary.winfo_width() <= bar.winfo_width()
    for _s, _a, _c, h in headers(app):
        assert h.winfo_width() == canvas_w                              # a group header spans the list like a row
        for child in h.winfo_children():
            assert child.winfo_x() + child.winfo_width() <= h.winfo_width()
    for card in app.check_cards.values():
        assert card.winfo_width() == canvas_w


def test_the_summary_with_every_status_still_fits_the_smallest_window(app, root):
    size(root, 800, 560)
    many = [R(f"c{i}", s) for i, s in enumerate(["FAIL", "ERROR", "WARN-RISK", "WARN", "PASS", "SKIP", "ODDSTATUS"] * 3)]
    app.engine.last_results = many
    app._render_cards(many)
    root.update()
    bar = app._dash_dropdown.master
    assert app._dash_dropdown.winfo_width() + app.dash_summary.winfo_reqwidth() + 32 + 8 <= bar.winfo_width()


def test_the_drop_down_is_wide_enough_for_its_longest_choice(app, root):
    from tkinter import font as tkfont
    f = tkfont.Font(root=root, font=app._dash_dropdown._spec)
    longest = max(f.measure(v) for v in dv.filter_values([]))
    assert app._dash_dropdown.winfo_reqwidth() >= longest + 20
    w = app._dash_dropdown.winfo_reqwidth()
    for v in dv.filter_values([]):
        app._dash_filter.set(v)
        root.update()
        assert app._dash_dropdown.winfo_reqwidth() == w


def test_clicking_a_header_opens_the_folded_group(app, root):
    size(root, 1020, 700)
    app._render_cards(app.engine.last_results)
    root.update()
    h = [x[3] for x in headers(app) if x[0] == "PASS"][0]
    h.event_generate("<Button-1>", x=3, y=3)
    root.update()
    assert "f_pass" in app.check_cards and app._dash_collapsed == ["SKIP"]
    assert [x[1] for x in headers(app) if x[0] == "PASS"] == ["▾"]
    assert (app.cards_frame.winfo_height()) > 0


def test_choosing_a_status_in_the_menu_filters_the_list(app, root):
    size(root, 1020, 700)
    app._render_cards(app.engine.last_results)
    labels = [app._dash_menu.entrycget(i, "label") for i in range(app._dash_menu.index("end") + 1) if app._dash_menu.type(i) != "separator"]
    assert labels[:3] == ["Show All (8)", "Needs attention (5)", "FAIL (1)"] and labels[-1] == "SKIP (1)"
    idx = [i for i in range(app._dash_menu.index("end") + 1) if app._dash_menu.type(i) != "separator"
           and app._dash_menu.entrycget(i, "label") == "WARN (2)"][0]
    app._dash_menu.invoke(idx)
    root.update()
    assert app._dash_filter.get() == "WARN" and app._dash_dropdown.cget("text") == "WARN"
    assert [x[0] for x in headers(app)] == ["WARN"] and set(app.check_cards) == {"d_warn", "e_warn"}
    app._dash_menu.invoke(0)
    root.update()
    assert app._dash_filter.get() == "Show All" and len(headers(app)) == 6


def test_the_view_bar_does_not_change_the_dashboard_canvas_width_logic(app, root):
    size(root, 700, 500)
    canvas = app._dash_canvas
    item = canvas.find_all()[0]
    for width in (700, 1400):
        size(root, width, 500)
        assert int(float(canvas.itemcget(item, "width"))) == canvas.winfo_width()


def test_long_lists_scroll_and_folding_keeps_the_position(app, root):
    size(root, 800, 560)
    many = [R(f"w{i}", "WARN") for i in range(40)] + [R(f"p{i}", "PASS") for i in range(10)]
    app.engine.last_results = many
    app._render_cards(many)
    root.update()
    canvas = app._dash_canvas
    assert canvas.yview()[1] < 1.0                          # 40 rows do not fit: the slim scrollbar is needed
    canvas.yview_moveto(0.4)
    root.update()
    top = canvas.yview()[0]
    h = [x[3] for x in headers(app) if x[0] == "PASS"][0]
    h.event_generate("<Button-1>", x=3, y=3)
    root.update()
    assert top > 0.1 and abs(canvas.yview()[0] - top) < 0.03, (top, canvas.yview())


def test_window_resize_with_folded_groups_keeps_header_widths(app, root):
    app._render_cards(app.engine.last_results)
    for width in (800, 1200, 900):
        size(root, width, 600)
        for _s, _a, _c, h in headers(app):
            assert h.winfo_width() == app._dash_canvas.winfo_width()


def test_rows_are_indented_under_their_group_header(app, root):
    size(root, 1020, 700)
    app._dash_collapsed = []
    app._render_cards(app.engine.last_results)
    root.update()
    heads = {s: h for s, _a, _c, h in headers(app)}
    for status, cid in (("FAIL", "a_fail"), ("WARN", "d_warn"), ("PASS", "f_pass")):
        card = app.check_cards[cid]
        row_badge = [w for w in walk(card) if w.winfo_class() == "Canvas"][0]
        head_badge = [w for w in heads[status].winfo_children() if w.winfo_class() == "Canvas"][0]
        assert row_badge.winfo_rootx() >= head_badge.winfo_rootx() + 16, (status, row_badge.winfo_rootx(), head_badge.winfo_rootx())
        assert card.winfo_rootx() == heads[status].winfo_rootx()              # the row background still starts at the window edge
        sev = [w for w in walk(card) if w.winfo_class() == "Label" and w.cget("text").startswith("[")][0]
        assert sev.winfo_rootx() + sev.winfo_width() <= card.winfo_rootx() + card.winfo_width()


def test_the_group_status_is_a_raised_button_and_clicking_it_folds(shield, app, root):
    size(root, 1020, 700)
    app._dash_collapsed = []
    app._render_cards(app.engine.last_results)
    root.update()
    head = [x[3] for x in headers(app) if x[0] == "WARN"][0]
    btn = [w for w in head.winfo_children() if isinstance(w, shield.GroupButton)][0]
    polys = [i for i in btn.find_all() if btn.type(i) == "polygon"]
    assert len(polys) == 3 and len({btn.itemcget(i, "fill") for i in polys}) == 3          # edge, rim and face are three different colours
    assert btn.winfo_reqheight() == 22 + 3 + 2 and str(btn.cget("cursor")) == "hand2"
    btn.event_generate("<Enter>")
    btn.event_generate("<ButtonPress-1>", x=5, y=5)
    btn.event_generate("<ButtonRelease-1>", x=5, y=5)
    root.update()
    assert "WARN" in app._dash_collapsed and "d_warn" not in app.check_cards
    lone = [x for x in headers(app) if x[0] == "FAIL"][0][3]
    assert isinstance(lone.winfo_children()[1], shield.GroupButton)


def test_a_lone_chosen_group_has_a_flat_badge(shield, app, root):
    app._render_cards(app.engine.last_results)
    app._dash_filter.set("WARN")
    app._on_dash_filter()
    root.update()
    head = headers(app)[0][3]
    assert not [w for w in head.winfo_children() if isinstance(w, shield.RoundButton)]
