"""Configure tab on a real (transparent) Tk window: the Enabled box is never pushed out of its row, the scan interval and Save & Apply sit on
the title line, long descriptions wrap instead of being cut, and the mouse wheel scrolls the page (and only the page that is showing)."""
import importlib.util
import logging
import types
import tempfile
from pathlib import Path

import pytest

tk = pytest.importorskip("tkinter")
ROOT = Path(__file__).resolve().parent.parent

CHECKS = {f"check_number_{i:02d}": {"enabled": i % 3 != 0, "severity": ("HIGH", "MEDIUM", "CRITICAL")[i % 3],
                                    "description": "Detects something that needs a long sentence to explain, " * (1 + i % 5)} for i in range(24)}


@pytest.fixture(scope="module")
def shield():
    spec = importlib.util.spec_from_file_location("shield_gui_cfgtab", ROOT / "everydayai-shield.py")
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


METHODS = ("_build_config_tab", "_build_config_view_bar", "_cfg_enabled", "_on_cfg_filter", "_on_cfg_view_change", "_toggle_cfg_group",
           "_on_check_toggled", "_refresh_config_counts", "_render_config_rows", "_render_cfg_group_header", "_render_cfg_row",
           "_scroll_router", "_render_on_demand_switch", "_show_on_demand", "_set_on_demand", "_defender_mode", "on_demand_enabled")


def build(shield, root, width=1000, height=700, tab="Configure", config=None):
    cls = shield.EverydayAIShieldApp
    frame = tk.Frame(root, bg="#000")
    frame.pack(fill="both", expand=True)
    shield.CONFIG_PATH = Path(tempfile.mkdtemp()) / "config.json"      # the view settings are saved beside this path: never the real one
    app = types.SimpleNamespace(root=root, cfg_frame=frame, config=config or {"checks": CHECKS, "scan_interval_seconds": 180},
                                _save_config_changes=lambda: None, _reload_checks=lambda: None, _active_tab=tab, mode="", redrawn=[],
                                logger=logging.getLogger("cfgtab-test"))
    app.registry = types.SimpleNamespace(_checks={"download_gates": types.SimpleNamespace(defender_mode=lambda: app.mode)})
    app.tray = types.SimpleNamespace(refresh_menu=lambda: app.redrawn.append(1))
    for name in METHODS:
        setattr(app, name, types.MethodType(getattr(cls, name), app))
    cls._build_config_tab(app)
    root.geometry(f"{width}x{height}+0+0")
    root.update()
    return app


def walk(w):
    for c in w.winfo_children():
        yield c
        yield from walk(c)


def canvases(app):
    """The scrolling list: a plain tk.Canvas (the buttons are RoundButton canvases) that holds the rows."""
    return [w for w in walk(app.cfg_frame) if type(w) is tk.Canvas]


def button(app, text):
    found = {w.cget("text"): w for w in walk(app.cfg_frame) if type(w).__name__ == "RoundButton"}
    assert sorted(found) == ["Save & Apply", "↺ Reload All Checks"]
    return found[text]


def save_button(app):
    return button(app, "Save & Apply")


@pytest.mark.parametrize("width", [560, 700, 1180])
def test_reload_sits_right_of_the_note_and_is_never_cut_off(shield, root, width):
    app = build(shield, root, width=width)
    reload_all = button(app, "↺ Reload All Checks")
    note = next(w for w in walk(app.cfg_frame) if w.winfo_class() == "Label" and w.cget("text").startswith("Toggle checks"))
    assert reload_all.winfo_ismapped() and note.winfo_rootx() + note.winfo_width() <= reload_all.winfo_rootx()
    assert note.winfo_width() >= note.winfo_reqwidth()
    assert reload_all.winfo_rootx() + reload_all.winfo_width() <= root.winfo_rootx() + root.winfo_width()
    assert reload_all.winfo_rooty() >= save_button(app).winfo_rooty() + save_button(app).winfo_height()


@pytest.mark.parametrize("width", [560, 700, 900, 1180, 1600])
def test_every_enabled_box_is_fully_inside_its_row_at_any_window_width(shield, root, width):
    app = build(shield, root, width=width)
    boxes = [w for w in walk(app.cfg_frame) if w.winfo_class() == "Checkbutton"]
    assert len(boxes) == len(CHECKS)
    for cb in boxes:
        row = cb.master
        assert cb.winfo_ismapped() and cb.winfo_width() > 20
        assert cb.winfo_rootx() >= row.winfo_rootx()
        assert cb.winfo_rootx() + cb.winfo_width() <= row.winfo_rootx() + row.winfo_width(), f"clipped at width {width}"
        assert row.winfo_rootx() + row.winfo_width() <= root.winfo_rootx() + root.winfo_width()


@pytest.mark.parametrize("width", [560, 1180])
def test_descriptions_wrap_inside_the_row_and_never_reach_the_enabled_box(shield, root, width):
    app = build(shield, root, width=width)
    for cb in [w for w in walk(app.cfg_frame) if w.winfo_class() == "Checkbutton"]:
        labels = [w for w in cb.master.winfo_children() if w.winfo_class() == "Label"]
        desc = max(labels, key=lambda w: len(w.cget("text")))
        assert int(desc.cget("wraplength")) >= 120
        assert desc.winfo_rootx() + desc.winfo_width() <= cb.winfo_rootx()          # the text ends before the box starts
        assert desc.winfo_reqwidth() <= desc.winfo_width() + 4                       # nothing is cut off at the side


def test_scan_interval_and_save_are_on_the_title_line(shield, root):
    app = build(shield, root, width=1000)
    title = next(w for w in walk(app.cfg_frame) if w.winfo_class() == "Label" and w.cget("text") == "Check Configuration")
    spin = next(w for w in walk(app.cfg_frame) if w.winfo_class() == "Spinbox")
    label = next(w for w in walk(app.cfg_frame) if w.winfo_class() == "Label" and w.cget("text").startswith("Scan interval"))
    save = save_button(app)
    mid = lambda w: w.winfo_rooty() + w.winfo_height() / 2         # noqa: E731
    assert max(mid(w) for w in (title, spin, label, save)) - min(mid(w) for w in (title, spin, label, save)) <= 8
    assert title.winfo_rootx() < label.winfo_rootx() < spin.winfo_rootx() < save.winfo_rootx()
    assert save.winfo_rootx() + save.winfo_width() <= root.winfo_rootx() + root.winfo_width()
    assert spin.winfo_rooty() < next(w for w in walk(app.cfg_frame) if w.winfo_class() == "Checkbutton").winfo_rooty()     # above the list


def test_the_header_stays_on_one_line_at_the_smallest_window(shield, root):
    w, h = shield.WINDOW["monitor"][1]
    app = build(shield, root, width=w, height=h)
    save = save_button(app)
    spin = next(x for x in walk(app.cfg_frame) if x.winfo_class() == "Spinbox")
    assert save.winfo_rootx() + save.winfo_width() <= root.winfo_rootx() + root.winfo_width()
    assert abs((save.winfo_rooty() + save.winfo_height() / 2) - (spin.winfo_rooty() + spin.winfo_height() / 2)) <= 8


def test_the_mouse_wheel_scrolls_the_configure_page_only_while_it_is_showing(shield, root):
    app = build(shield, root, height=500)
    canvas = [c for c in canvases(app)][0]
    assert canvas.yview()[0] == 0.0 and canvas.yview()[1] < 1.0                     # the list is taller than the window
    router = app._scroll_router()
    router.on_wheel(types.SimpleNamespace(delta=-120))
    assert canvas.yview()[0] > 0.0
    here = canvas.yview()[0]
    router.on_wheel(types.SimpleNamespace(delta=120))
    assert canvas.yview()[0] < here
    app._active_tab = "Dashboard"
    before = canvas.yview()[0]
    router.on_wheel(types.SimpleNamespace(delta=-120))
    assert canvas.yview()[0] == before


def test_arrow_keys_do_not_scroll_the_page_while_the_scan_interval_box_has_focus(shield, root):
    app = build(shield, root, height=500)
    canvas = canvases(app)[0]
    spin = next(w for w in walk(app.cfg_frame) if w.winfo_class() == "Spinbox")
    router = app._scroll_router()
    router.on_key(1, "pages")(types.SimpleNamespace(widget=spin))
    assert canvas.yview()[0] == 0.0
    router.on_key(1, "pages")(types.SimpleNamespace(widget=canvas))
    assert canvas.yview()[0] > 0.0
    router.on_jump(0.0)(types.SimpleNamespace(widget=canvas))
    assert canvas.yview()[0] == 0.0


def test_the_checkbox_still_saves_the_setting_and_the_interval_variable_is_kept(shield, root):
    saved = []
    app = build(shield, root)
    app._save_config_changes = lambda: saved.append(1)
    assert app._interval_var.get() == 180 and len(app._check_vars) == len(CHECKS)
    assert [v.get() for v in app._check_vars.values()][:3] == [False, True, True]


# ---- grouping, filter, search, folding (config_view.py)

def rows_of(app):
    return [w for w in walk(app.cfg_frame) if w.winfo_class() == "Checkbutton"]


def headers_of(app):
    return [w for w in walk(app._cfg_inner) if type(w).__name__ in ("GroupButton", "RoundBadge")]


def pick(app, label):
    i = [i for i in range(app._cfg_menu.index("end") + 1) if app._cfg_menu.type(i) == "radiobutton"
         and app._cfg_menu.entrycget(i, "label").startswith(label)][0]
    app._cfg_menu.invoke(i)
    app.root.update()


def test_groups_follow_severity_order_and_every_check_is_listed_once(shield, root):
    app = build(shield, root)
    assert [h.cget("text") for h in headers_of(app)] == ["CRITICAL", "HIGH", "MEDIUM"]       # the test checks have no LOW
    assert len(rows_of(app)) == len(CHECKS)
    assert all(type(h).__name__ == "GroupButton" for h in headers_of(app))


@pytest.mark.parametrize("width", [800, 1000, 1600])
def test_rows_sit_under_the_group_badge_not_at_the_window_edge(shield, root, width):
    app = build(shield, root, width=width)
    badge = headers_of(app)[0]
    for cb in rows_of(app):
        assert cb.master.winfo_rootx() >= badge.winfo_rootx() + 8


def test_the_bar_fits_at_the_smallest_window_and_the_summary_is_not_cut(shield, root):
    w, h = shield.WINDOW["monitor"][1]
    app = build(shield, root, width=w, height=h)
    right = root.winfo_rootx() + root.winfo_width()
    assert app._cfg_summary.winfo_ismapped() and app._cfg_summary.winfo_rootx() + app._cfg_summary.winfo_width() <= right
    assert app._cfg_search.winfo_rootx() + app._cfg_search.winfo_width() < app._cfg_summary.winfo_rootx()
    assert app._cfg_summary.winfo_reqwidth() <= app._cfg_summary.winfo_width() + 2


def test_a_folded_group_hides_its_rows_and_keeps_the_scroll_place(shield, root):
    app = build(shield, root, height=400)
    canvas = app._cfg_canvas
    canvas.yview_moveto(0.5)
    root.update()
    before = canvas.yview()[0]
    first = headers_of(app)[0]
    first.invoke()
    root.update()
    assert app._cfg_collapsed == ["CRITICAL"]
    assert len(rows_of(app)) < len(CHECKS) and "▸" in [w.cget("text") for w in walk(app._cfg_inner) if w.winfo_class() == "Label"]
    assert canvas.yview()[0] > 0.0 and before > 0.0


def test_the_filter_menu_and_the_search_box_narrow_the_list_and_back(shield, root):
    app = build(shield, root)
    pick(app, "Disabled")
    assert 0 < len(rows_of(app)) < len(CHECKS) and all(not v.get() for c, v in app._check_vars.items() if c in names_of(app))
    pick(app, "Show All")
    assert len(rows_of(app)) == len(CHECKS)
    app._cfg_query.set("check_number_05")
    root.update()
    assert names_of(app) == ["check_number_05"]
    assert [h.cget("text") for h in headers_of(app)] and type(headers_of(app)[0]).__name__ == "RoundBadge"
    app._cfg_query.set("no such thing")
    root.update()
    assert rows_of(app) == [] and any(w.cget("text").startswith("No checks match") for w in walk(app._cfg_inner) if w.winfo_class() == "Label")
    app._cfg_query.set("")
    root.update()
    assert len(rows_of(app)) == len(CHECKS)


def names_of(app):
    return [w.cget("text") for w in walk(app._cfg_inner) if w.winfo_class() == "Label" and w.cget("text") in app._check_vars]


def test_clicking_a_switch_updates_the_count_and_keeps_the_row_in_a_filtered_view(shield, root):
    app = build(shield, root)
    pick(app, "Enabled")
    n = len(rows_of(app))
    box = rows_of(app)[0]
    before = app._cfg_summary.cget("text")
    box.invoke()
    root.update()
    assert len(rows_of(app)) == n and app._cfg_summary.cget("text") != before          # the row stays; the count moves
    pick(app, "Enabled")
    assert len(rows_of(app)) == n - 1


@pytest.mark.parametrize("width", [800, 1180])
def test_every_enabled_box_stays_inside_its_row_with_grouping(shield, root, width):
    app = build(shield, root, width=width)
    for cb in rows_of(app):
        assert cb.winfo_rootx() + cb.winfo_width() <= cb.master.winfo_rootx() + cb.master.winfo_width()
        assert cb.master.winfo_rootx() + cb.master.winfo_width() <= root.winfo_rootx() + root.winfo_width()


# ---- the Defender scan of downloads, a switch inside the download guard's row

@pytest.fixture
def guard_tab(shield, root, monkeypatch):
    saved = []
    monkeypatch.setattr(shield, "save_config", lambda cfg, path: saved.append(dict(cfg["checks"]["download_guard"])))

    def make(width=1000, **own):
        config = {"scan_interval_seconds": 180, "checks": {**CHECKS, "download_guard": {"severity": "HIGH", "description": "Looks at new downloads", **own}}}
        app = build(shield, root, width=width, config=config)
        app.saved = saved
        app._save_config_changes = lambda: config["checks"]["download_guard"].update(enabled=app._check_vars["download_guard"].get())
        return app
    return make


def guard_box(app):
    return next(w for w in app._od_box.master.winfo_children() if w.winfo_class() == "Checkbutton" and w is not app._od_box)


@pytest.mark.parametrize("width", [560, 800, 1180])
def test_the_scan_switch_sits_inside_the_guards_row_and_is_not_cut_off(root, guard_tab, width):
    app = guard_tab(width=width, enabled=True)
    row, name = app._od_box.master, app._cfg_names["download_guard"]
    label = next(w for w in row.winfo_children() if w.winfo_class() == "Label" and w.cget("text").startswith("└"))
    assert label.cget("text") == "└ Defender scan of downloads (eShield On-Demand)" and name.master is row
    assert label.winfo_rooty() >= name.winfo_rooty() + name.winfo_height() and label.winfo_rootx() > name.winfo_rootx()
    assert label.winfo_width() >= label.winfo_reqwidth() and label.winfo_rootx() + label.winfo_width() <= app._od_box.winfo_rootx()
    assert app._od_box.winfo_rootx() == guard_box(app).winfo_rootx()                  # the two boxes stand under each other
    for w in (app._od_box, app._od_note):
        assert w.winfo_ismapped() and w.winfo_rootx() + w.winfo_width() <= row.winfo_rootx() + row.winfo_width()
    assert app._od_note.winfo_rooty() >= label.winfo_rooty() + label.winfo_height()
    assert app._cfg_summary.cget("text").startswith("25 checks")      # not a check of its own


def test_it_says_what_the_scan_is_doing(guard_tab):
    app = guard_tab(enabled=True)
    assert app._od_note.cget("text").startswith("On, but only while") and app._od_var.get()
    for mode, words in (("Passive Mode", "Paused: Defender is not the active antivirus"), ("Normal", "On: Defender scans")):
        app.mode = mode
        app._show_on_demand()
        assert app._od_note.cget("text").startswith(words)


def test_it_is_greyed_out_while_the_guard_is_off_and_comes_back_with_it(root, guard_tab):
    app = guard_tab(enabled=False)
    assert str(app._od_box.cget("state")) == "disabled" and app._od_note.cget("text").startswith("Off: it is part of the download guard")
    guard_box(app).invoke()
    assert str(app._od_box.cget("state")) == "normal" and app.redrawn == [1]


def test_clicking_it_changes_only_the_scan_and_the_tray_follows(guard_tab, caplog):
    app = guard_tab(enabled=True, on_demand_scan="auto")
    with caplog.at_level(logging.INFO, logger="cfgtab-test"):
        app._od_box.invoke()
    assert app.saved[-1]["on_demand_scan"] == "off" and app.saved[-1]["enabled"] is True and app._od_note.cget("text") == "Off" and app.redrawn == [1]
    assert "eShield On-Demand switched off from the Configure tab" in caplog.text
    app._od_box.invoke()
    assert app.saved[-1]["on_demand_scan"] == "auto" and app._od_var.get()


def test_the_tray_switch_shows_in_the_tab(guard_tab):
    app = guard_tab(enabled=False, on_demand_scan="off")
    before = app._cfg_summary.cget("text")
    app._set_on_demand(True, "tray")
    assert app._od_var.get() and app._check_vars["download_guard"].get() and str(app._od_box.cget("state")) == "normal"
    assert app._cfg_summary.cget("text") != before and app._cfg_names["download_guard"].cget("fg") == "#fff"


def test_nothing_fails_while_the_row_is_not_drawn(guard_tab):
    app = guard_tab(enabled=True)
    app._cfg_query.set("check_number_05")
    app._set_on_demand(False, "tray")
    app._cfg_query.set("defender scan")
    assert app._od_box.winfo_exists() and app._od_var.get() is False
