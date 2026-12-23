"""Mouse-wheel and keyboard scrolling for a window with several scrollable tabs.

Tk keeps one "all widgets" binding per event, so two tabs that each call bind_all would replace each other. One ScrollRouter owns those
bindings for the window instead: each tab registers its canvas under the tab's name, and an event goes to the canvas of the tab that is
showing, and only while that canvas is taller than the window (nothing to scroll means nothing happens).

Up/Down/Home/End are left alone while the focus is in a text box or a spin box, where they belong to the box (the scan interval).
No Tk import: the router only calls `yview`, `yview_scroll` and `yview_moveto` on what it is given, so it is tested with stand-ins.
Stdlib only; gui_widgets supplies the two pure helpers.
"""
from __future__ import annotations

from gui_widgets import needs_scrollbar, wheel_steps

TEXT_CLASSES = frozenset({"Entry", "TEntry", "Spinbox", "TSpinbox", "Text", "TCombobox"})
KEYS = (("<Up>", -1, "units"), ("<Down>", 1, "units"), ("<Prior>", -1, "pages"), ("<Next>", 1, "pages"))


def in_text_box(event) -> bool:
    """True when the key event comes from a widget that uses these keys itself."""
    try:
        return event.widget.winfo_class() in TEXT_CLASSES
    except Exception:
        return False


class ScrollRouter:
    def __init__(self, active_tab):
        """`active_tab()` returns the name of the tab that is showing."""
        self._active, self._canvases = active_tab, {}

    def register(self, tab: str, canvas) -> None:
        self._canvases[tab] = canvas

    def target(self):
        """The canvas to scroll now, or None (no canvas for this tab, or everything already fits)."""
        canvas = self._canvases.get(self._active())
        if canvas is None:
            return None
        try:
            return canvas if needs_scrollbar(*canvas.yview()) else None
        except Exception:
            return None

    def on_wheel(self, event) -> None:
        canvas = self.target()
        if canvas is not None:
            canvas.yview_scroll(wheel_steps(event.delta), "units")

    def on_key(self, amount: int, unit: str):
        def handler(event):
            canvas = self.target()
            if canvas is not None and not in_text_box(event):
                canvas.yview_scroll(amount, unit)
        return handler

    def on_jump(self, fraction: float):
        def handler(event):
            canvas = self.target()
            if canvas is not None and not in_text_box(event):
                canvas.yview_moveto(fraction)
        return handler

    def install(self, widget) -> None:
        """The one place the window-wide bindings are made."""
        widget.bind_all("<MouseWheel>", self.on_wheel)
        for sequence, amount, unit in KEYS:
            widget.bind_all(sequence, self.on_key(amount, unit))
        widget.bind_all("<Home>", self.on_jump(0.0))
        widget.bind_all("<End>", self.on_jump(1.0))
