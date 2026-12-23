"""About box on a real (invisible) Tk window: what it shows, that it fits, that only one opens, and that Copy puts the details on the clipboard."""
import importlib.util
import types
from pathlib import Path

import pytest

tk = pytest.importorskip("tkinter")
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def shield():
    spec = importlib.util.spec_from_file_location("shield_about_gui", ROOT / "everydayai-shield.py")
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
    r.geometry("900x600+0+0")
    r.update()
    yield r
    r.destroy()


def fake_app(shield, root):
    cls = shield.EverydayAIShieldApp
    app = types.SimpleNamespace(root=root)
    for name in ("_show_about", "_copy_about", "_center_on_root"):
        setattr(app, name, types.MethodType(getattr(cls, name), app))
    return app


def walk(w):
    for c in w.winfo_children():
        yield c
        yield from walk(c)


def box(root):
    found = [w for w in root.winfo_children() if w.winfo_class() == "Toplevel"]
    return found[0] if found else None


def test_it_shows_the_product_version_source_version_and_author(shield, root):
    import version
    app = fake_app(shield, root)
    app._show_about()
    root.update()
    win = box(root)
    texts = [w.cget("text") for w in walk(win) if w.winfo_class() == "Label"]
    assert win.title() == "About " + version.APP_NAME
    for needed in (version.APP_NAME, version.__version__, version.AUTHOR, "Source version", "Product", "Author", "Version", "Help"):
        assert any(needed in t for t in texts), (needed, texts)
    assert version.AUTHOR == "Tony Tran"
    src = next(t for t in texts if t.endswith(")") and "(" in t and "README" not in t and "Product" not in t and "AI Security" not in t)
    assert src and (src.startswith(shield.build_info.source_version(shield.BASE_DIR)["short"]) or "not available" in src)


def test_the_box_fits_on_screen_and_its_buttons_are_inside_it(shield, root):
    app = fake_app(shield, root)
    app._show_about()
    root.update()
    win = box(root)
    assert win.winfo_width() <= 720 and win.winfo_height() <= 520 and win.winfo_x() >= 0 and win.winfo_y() >= 0
    buttons = [w for w in walk(win) if type(w).__name__ == "RoundButton"]
    assert len(buttons) == 2
    for b in buttons:
        assert b.winfo_ismapped() and b.winfo_rootx() + b.winfo_width() <= win.winfo_rootx() + win.winfo_width()
        assert b.winfo_rooty() + b.winfo_height() <= win.winfo_rooty() + win.winfo_height()
    assert not win.resizable()[0] and not win.resizable()[1]


def test_a_second_request_brings_the_same_box_forward_and_a_closed_one_can_open_again(shield, root):
    app = fake_app(shield, root)
    app._show_about()
    app._show_about()
    assert len([w for w in root.winfo_children() if w.winfo_class() == "Toplevel"]) == 1
    box(root).destroy()
    root.update()
    app._show_about()
    assert len([w for w in root.winfo_children() if w.winfo_class() == "Toplevel"]) == 1


def test_copy_details_puts_every_row_on_the_clipboard_and_says_so(shield, root):
    import version
    app = fake_app(shield, root)
    app._show_about()
    root.update()
    win = box(root)
    note = next(w for w in walk(win) if w.winfo_class() == "Label" and w.cget("text") == "")
    rows = shield.about.about_rows(version, shield.build_info.source_version(shield.BASE_DIR))
    app._copy_about(rows, note)
    clip = root.clipboard_get()
    assert "Author: Tony Tran" in clip and f"Version: {version.__version__}" in clip and "Source version: " in clip
    assert note.cget("text") == "Copied to the clipboard."


def test_a_clipboard_that_cannot_be_written_is_reported_not_raised(shield, root):
    app = fake_app(shield, root)
    note = tk.Label(root, text="")
    broken = types.SimpleNamespace(clipboard_clear=lambda: (_ for _ in ()).throw(tk.TclError("busy")), clipboard_append=lambda t: None)
    app.root = broken
    app._copy_about([("A", "b")], note)
    assert note.cget("text") == "Could not copy to the clipboard."


def test_it_opens_centred_on_the_screen_while_the_main_window_is_hidden(shield, root):
    root.withdraw()
    app = fake_app(shield, root)
    app._show_about()
    root.update()
    win = box(root)
    assert win is not None and win.winfo_x() >= 0
    assert abs((win.winfo_x() + win.winfo_width() / 2) - win.winfo_screenwidth() / 2) < 40
