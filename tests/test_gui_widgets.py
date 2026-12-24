"""Rounded widgets. The pure helpers need no display; the widget tests are skipped when there is none."""
import importlib.util
import types
from pathlib import Path

import pytest

tk = pytest.importorskip("tkinter")
import gui_widgets as gw  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FONT = ("Segoe UI", 10)


# ---- pure helpers -----------------------------------------------------------------------------

def test_shade_darkens_and_lightens():
    assert gw.shade("#808080", 0.5) == "#404040"
    assert gw.shade("#000000", 2) == "#ffffff"
    assert gw.shade("#7c6af7", 1) == "#7c6af7"


def test_shade_leaves_other_colour_names_alone():
    assert gw.shade("red", 0.5) == "red" and gw.shade("#12", 0.5) == "#12" and gw.shade("#zzzzzz", 0.5) == "#zzzzzz"


def test_rounded_points_are_inside_the_box_and_the_corner_is_cut():
    pts = gw.rounded_points(1, 1, 101, 41, 8)
    xs, ys = pts[0::2], pts[1::2]
    assert min(xs) == 1 and max(xs) == 101 and min(ys) == 1 and max(ys) == 41
    assert pts[:2] == [9, 1]                        # the top edge starts after the corner, not at x0


def test_rounded_points_clamp_a_huge_radius():
    pts = gw.rounded_points(0, 0, 40, 20, 999)
    assert min(pts) >= 0 and max(pts[0::2]) <= 40 and max(pts[1::2]) <= 20


def test_widget_attributes_do_not_reuse_tkinter_names():
    """tkinter keeps its own state on the widget (_w = Tcl path, _name, master, tk, children ...). Assigning one of those,
    as an earlier version did with _w for the width, breaks the widget and the whole window with it."""
    import ast
    reserved = {"_w", "_name", "master", "tk", "children", "widgetName", "_tclCommands", "_last_child_ids", "_windowingsystem"}
    for name in ("gui_widgets.py", "gui_forms.py"):
        source = (ROOT / name).read_text(encoding="utf-8")
        # Names assigned on self, read from the syntax tree: a text search also caught reads such as
        # "x, y = self.winfo_rootx(), self.winfo_rooty()", which is not an assignment to winfo_rooty.
        mine = {n.attr for n in ast.walk(ast.parse(source))
                if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Store)
                and isinstance(n.value, ast.Name) and n.value.id == "self"}
        assert mine, f"{name}: no attribute assignments found, so the check itself is broken"
        assert not (mine & reserved), (name, mine & reserved)
        assert not (mine & set(dir(tk.Canvas))), (name, mine & set(dir(tk.Canvas)))


def test_scrollbar_is_needed_only_when_the_list_overflows():
    assert gw.needs_scrollbar(0.0, 1.0) is False and gw.needs_scrollbar("0", "1") is False
    assert gw.needs_scrollbar(0.0, 0.6) is True and gw.needs_scrollbar(0.3, 1.0) is True


def test_wheel_notch_is_one_unit_and_small_touchpad_steps_still_move():
    assert gw.wheel_steps(120) == -1 and gw.wheel_steps(-120) == 1 and gw.wheel_steps(240) == -2
    assert gw.wheel_steps(30) == -1 and gw.wheel_steps(-30) == 1 and gw.wheel_steps(0) == 0


def test_tab_layout_and_hit_test():
    spans = gw.tab_layout([100, 60], gap=4, left=16)
    assert spans == [(16, 116), (120, 180)]
    assert [gw.tab_at(spans, x) for x in (0, 16, 115, 116, 119, 120, 179, 180)] == [None, 0, 0, None, None, 1, 1, None]


def test_only_the_links_of_a_card_are_plain_tk_buttons():
    code = (ROOT / "everydayai-shield.py").read_text(encoding="utf-8")
    assert code.count("tk.Button(") == 1 and "def link_button(" in code.split("tk.Button(")[0][-200:]


# ---- widgets (need a display) -----------------------------------------------------------------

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


def button(root, **kw):
    kw.setdefault("command", None)
    cmd = kw.pop("command")
    return gw.RoundButton(root, "Go", cmd, bg="#7c6af7", fg="#fff", font=FONT, **kw)


def event(x=5, y=5):
    return types.SimpleNamespace(x=x, y=y)


def test_click_runs_the_command_only_when_released_inside(root):
    hits = []
    b = button(root, command=lambda: hits.append(1))
    b._on_press(event()); b._on_release(event())
    assert hits == [1]
    b._on_press(event()); b._on_release(event(x=9999))
    assert hits == [1]                              # dragged off the button: no click


def test_disabled_button_does_nothing_and_has_no_hand_cursor(root):
    hits = []
    b = button(root, command=lambda: hits.append(1), state="disabled")
    b._on_press(event()); b._on_release(event()); b.invoke()
    assert hits == [] and str(b.cget("cursor")) == "" and b.cget("state") == "disabled"
    b.configure(state="normal")
    b.invoke()
    assert hits == [1] and str(b.cget("cursor")) == "hand2"


def test_look_changes_on_hover_press_and_disabled(root):
    b = button(root)
    rest = b._face_colors()[0]
    b._hover = True
    assert b._face_colors()[0] != rest
    b._pressed = True
    assert b._face_colors()[0] == gw.shade(b._color, 0.9)
    b._state = "disabled"
    assert b._face_colors()[0] == gw.DISABLED_FACE and b._face_colors()[1] == gw.DISABLED_TEXT


def test_button_is_raised_but_badge_is_flat(root):
    b = button(root)
    badge = gw.RoundBadge(root, "WARN", bg="#eab308", fg="#000", font=FONT)
    count = lambda w: len(w.find_all())
    assert count(b) == 3 and count(badge) == 2      # button: edge + face + text; badge: face + text
    assert str(b.cget("cursor")) == "hand2" and str(badge.cget("cursor")) == ""


def test_text_change_resizes_and_badge_takes_bg_and_text(root):
    b = button(root)
    before = int(b.cget("width"))
    b.configure(text="Ack-All (12)")
    assert b.cget("text") == "Ack-All (12)" and int(b.cget("width")) > before
    badge = gw.RoundBadge(root, "WARN", bg="#eab308", fg="#000", font=FONT)
    badge.configure(text="  PASS  ", bg="#22c55e", fg="#000")
    assert badge.cget("text") == "PASS" and badge.cget("bg") == "#22c55e"


def test_scan_now_and_status_badge_have_the_same_height_and_row(root):
    spec = importlib.util.spec_from_file_location("shield_gui_header", ROOT / "everydayai-shield.py")
    shield = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(shield)
    app = types.SimpleNamespace(root=root, run_scan_now=lambda: None)
    shield.EverydayAIShieldApp._build_header(app)
    root.update()
    buttons = [w for w in app.status_badge.master.winfo_children() if isinstance(w, gw.RoundButton)]
    scan = next(w for w in buttons if "Scan Now" in w.cget("text"))      # chosen by name: Ack-All is a button too
    ack = app.ack_all_btn
    badge = app.status_badge
    assert len(buttons) == 2 and ack in buttons and scan is not ack
    assert badge.winfo_reqheight() == scan.winfo_reqheight() == ack.winfo_reqheight()
    assert badge.winfo_y() == scan.winfo_y() == ack.winfo_y()
    assert scan.winfo_x() < badge.winfo_x() < ack.winfo_x()               # [Scan Now] [status] [Ack-All]


def test_the_window_builds_header_tabs_and_status_bar(root):
    """The real start-up path: everything the main window creates, without starting the scan engine or the tray."""
    import logging
    spec = importlib.util.spec_from_file_location("shield_gui_build", ROOT / "everydayai-shield.py")
    shield = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(shield)
    cls = shield.EverydayAIShieldApp
    app = types.SimpleNamespace(
        root=root, logger=logging.getLogger("test-build"),
        config={"scan_interval_seconds": 60, "checks": {"demo": {"severity": "HIGH", "enabled": True, "description": "d"}}},
        engine=types.SimpleNamespace(history=None, registry=types.SimpleNamespace(_checks={}), last_results=[]))
    for name, fn in vars(cls).items():
        if callable(fn) and not name.startswith("__"):
            setattr(app, name, types.MethodType(fn, app))
    app._build_header()
    app._build_tabs()
    app._build_status_bar()
    root.update()
    assert isinstance(app.ack_all_btn, gw.RoundButton) and app.ack_all_btn.cget("text") == "Ack-All"
    assert isinstance(app.tab_bar, gw.TabBar) and list(app.tab_frames) == ["Dashboard", "Live Log", "AI Evidence", "Configure"]
    # "Last scan" is flat text at the right end of the tab row; Ack-All is in the header, right of the status badge
    assert app.tab_bar.right_text == "Last scan: —"
    app.tab_bar.set_right_text("Last scan: 2026-12-22 15:55:00")
    assert app.tab_bar.right_text.endswith("15:55:00")
    # switching pages shows exactly one
    app.tab_bar.select("Configure", notify=True)
    root.update()
    assert [n for n, f in app.tab_frames.items() if f.winfo_manager() == "pack"] == ["Configure"]


def test_button_can_carry_its_own_disabled_look(root):
    off = {"face": "#2E2518", "fg": "#C59A3C", "edge": "#1d180f", "border": "#B5842B", "highlight": "#8F7436"}
    b = gw.RoundButton(root, "Ack-All", None, bg="#eab308", fg="#000", font=FONT, state="disabled", disabled=off)
    polys = [i for i in b.find_all() if b.type(i) == "polygon"]
    face = polys[-1]
    assert b.itemcget(face, "fill") == "#2E2518" and b.itemcget(face, "outline") == "#B5842B"
    # still raised while greyed: a darker lower edge and a lighter top rim are drawn under the face
    assert [b.itemcget(i, "fill") for i in polys] == ["#1d180f", "#8F7436", "#2E2518"]
    b.configure(state="normal")
    face = [i for i in b.find_all() if b.type(i) == "polygon"][-1]
    assert b.itemcget(face, "fill") == "#eab308"
    plain = gw.RoundButton(root, "Go", None, bg="#7c6af7", fg="#fff", font=FONT, state="disabled")
    face = [i for i in plain.find_all() if plain.type(i) == "polygon"][-1]
    assert plain.itemcget(face, "fill") == gw.DISABLED_FACE          # buttons without a custom look keep the grey


def test_tab_bar_shows_flat_text_at_the_right_end_level_with_the_tabs(root):
    tabs = gw.TabBar(root, ["Dashboard", "Live Log"], None, bar_bg="#14111E", inactive_bg="#1A1826", active_bg="#1E1D2B",
                     border="#2C2B3D", accent="#7C6AEF", fg="#9A9AB0", active_fg="#fff", font=FONT,
                     right_text="Last scan: —", right_fg="#9A9AB0", right_font=("Segoe UI", 9))
    tabs._tab_resize(types.SimpleNamespace(width=1000))
    texts = [i for i in tabs.find_all() if tabs.type(i) == "text"]
    mine = [i for i in texts if tabs.itemcget(i, "text").startswith("Last scan")]
    assert len(mine) == 1 and tabs.itemcget(mine[0], "anchor") == "e"
    tabs.set_right_text("Last scan: 2026-12-22 15:55:00")
    assert tabs.right_text.endswith("15:55:00")
    x0, x1 = tabs._tab_spans[0]
    tabs._tab_click(event(x=990))                      # a click on the text selects nothing
    assert tabs.selected == "Dashboard"
