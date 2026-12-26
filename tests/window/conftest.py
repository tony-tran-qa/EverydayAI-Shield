"""One invisible window for each test, and the program loaded once for each file. The clipboard is a stand-in: a test never touches the one of the person at the PC."""
import pytest

from tests.support import load_app


@pytest.fixture(scope="module")
def shield():
    pytest.importorskip("tkinter")
    return load_app()


@pytest.fixture
def root():
    tk = pytest.importorskip("tkinter")
    try:
        window = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"no display available: {exc}")
    window.attributes("-alpha", 0.0)                                # see-through, but really there, so everything gets a real size
    window.geometry("+0+0")
    window.update()
    yield window
    window.destroy()


@pytest.fixture(autouse=True)
def own_clipboard(monkeypatch):
    try:
        import tkinter as tk
    except ImportError:
        yield
        return
    held = []

    def get(_widget, **_kw):
        if not held:
            raise tk.TclError("the clipboard is empty")
        return "".join(held)
    monkeypatch.setattr(tk.Misc, "clipboard_clear", lambda _widget, **_kw: held.clear())
    monkeypatch.setattr(tk.Misc, "clipboard_append", lambda _widget, text, **_kw: held.append(text))
    monkeypatch.setattr(tk.Misc, "clipboard_get", get)
    yield
