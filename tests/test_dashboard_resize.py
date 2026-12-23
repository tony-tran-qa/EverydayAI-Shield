"""The dashboard column must grow and shrink with the window (no fixed-width black gap)."""

import importlib.util
import logging
import types
from pathlib import Path

import pytest

tk = pytest.importorskip("tkinter")
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def shield():
    spec = importlib.util.spec_from_file_location("shield_gui_resize", ROOT / "everydayai-shield.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def root():
    try:
        r = tk.Tk()
    except tk.TclError:
        pytest.skip("no display available")
    r.attributes("-alpha", 0.0)  # fully transparent, but still mapped so it gets a real size
    r.geometry("+0+0")
    r.update()
    yield r
    r.destroy()


def _canvas_and_window(frame):
    canvas = next(w for w in frame.winfo_children() if isinstance(w, tk.Canvas))
    return canvas, canvas.find_all()[0]


def test_dashboard_column_follows_window_width(shield, root):
    frame = tk.Frame(root)
    frame.pack(fill="both", expand=True)
    fake_self = types.SimpleNamespace(dash_frame=frame, root=root, _active_tab="Dashboard", config={},
                                      logger=logging.getLogger("test-dashboard-resize"))
    for name in ("_scroll_router", "_build_view_bar", "_rebuild_filter_menu", "_on_dash_filter"):
        setattr(fake_self, name, types.MethodType(getattr(shield.EverydayAIShieldApp, name), fake_self))
    shield.EverydayAIShieldApp._build_dashboard_tab(fake_self)
    canvas, item = _canvas_and_window(frame)
    for width in (700, 1400):
        root.geometry(f"{width}x500")
        root.update()
        assert int(float(canvas.itemcget(item, "width"))) == canvas.winfo_width()


def test_wrap_to_width_rewraps_label(shield, root):
    label = tk.Label(root, text="word " * 200, justify="left", wraplength=100)
    label.pack(fill="x")
    shield.wrap_to_width(label)
    root.geometry("900x300")
    root.update()
    assert int(label.cget("wraplength")) == max(200, label.winfo_width() - 8)