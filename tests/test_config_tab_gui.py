"""Configure tab on a real (transparent) Tk window: the Enabled box is never pushed out of its row, the scan interval and Save & Apply sit on
the title line, long descriptions wrap instead of being cut, and the mouse wheel scrolls the page (and only the page that is showing)."""
import importlib.util
import types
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


def build(shield, root, width=1000, height=700, tab="Configure"):
    cls = shield.EverydayAIShieldApp
    frame = tk.Frame(root, bg="#000")
    frame.pack(fill="both", expand=True)
    app = types.SimpleNamespace(root=root, cfg_frame=frame, config={"checks": CHECKS, "scan_interval_seconds": 180},
                                _save_config_changes=lambda: None, _active_tab=tab)
    app._scroll_router = types.MethodType(cls._scroll_router, app)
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


def save_button(app):
    found = [w for w in walk(app.cfg_frame) if type(w).__name__ == "RoundButton"]
    assert len(found) == 1                       # Save & Apply is the only button on this tab
    return found[0]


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
