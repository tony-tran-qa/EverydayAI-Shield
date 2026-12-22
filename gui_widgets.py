"""Small rounded widgets for the EverydayAI-Shield window.

RoundButton - rounded corners, a darker lower edge (so it looks raised, 2-D) and a pressed state: it reads as a button.
RoundBadge  - the same rounded shape but flat, no edge, no hover, no hand cursor: status text such as WARN or PASS.
              An optional 1px border gives the tinted look (dark fill, coloured border, coloured text).
TabBar      - tabs drawn on a Canvas: rounded top corners, a purple accent cap on the selected tab, and optional flat text
              at the right end of the strip (the "Last scan" time).
AutoScrollbar - a scrollbar that shows only while the list is taller than the window.

shade(), rounded_points(), tab_layout(), tab_at(), needs_scrollbar() and wheel_steps() are pure helpers with no GUI
dependency, so they are tested without a display."""

import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk

SHADOW = 3        # px of darker edge under a raised button
RADIUS = 8        # px, corner radius
DISABLED_FACE = "#33334a"
DISABLED_EDGE = "#22222f"
DISABLED_TEXT = "#7a7a95"


def shade(color: str, factor: float) -> str:
    """'#rrggbb' made darker (factor < 1) or lighter (factor > 1). Anything that is not '#rrggbb' is returned unchanged."""
    if not (isinstance(color, str) and len(color) == 7 and color[0] == "#"):
        return color
    try:
        rgb = [int(color[i:i + 2], 16) for i in (1, 3, 5)]
    except ValueError:
        return color
    if factor <= 1:
        rgb = [c * factor for c in rgb]
    else:
        rgb = [c + (255 - c) * (factor - 1) for c in rgb]
    return "#%02x%02x%02x" % tuple(max(0, min(255, round(c))) for c in rgb)


def rounded_points(x0, y0, x1, y1, r):
    """Polygon points of a rounded rectangle for Canvas.create_polygon(..., smooth=True)."""
    r = max(0, min(r, (x1 - x0) / 2, (y1 - y0) / 2))
    return [x0 + r, y0, x0 + r, y0, x1 - r, y0, x1 - r, y0, x1, y0, x1, y0 + r, x1, y0 + r, x1, y1 - r,
            x1, y1 - r, x1, y1, x1 - r, y1, x1 - r, y1, x0 + r, y1, x0 + r, y1, x0, y1, x0, y1 - r,
            x0, y1 - r, x0, y0 + r, x0, y0 + r, x0, y0]


def needs_scrollbar(lo, hi) -> bool:
    """True when the visible part (lo..hi as fractions, from a scroll command) is smaller than the whole list."""
    return float(lo) > 0.0005 or float(hi) < 0.9995


def wheel_steps(delta) -> int:
    """Mouse-wheel delta -> scroll units (negative scrolls up). One notch is 120; smaller touchpad deltas still move one unit."""
    delta = int(delta)
    if delta == 0:
        return 0
    steps = int(delta / 120) or (1 if delta > 0 else -1)
    return -steps


def tab_layout(widths, gap=4, left=16):
    """[(x0, x1), ...] of tabs laid out left to right with a gap between them."""
    spans, x = [], left
    for w in widths:
        spans.append((x, x + w))
        x += w + gap
    return spans


def tab_at(spans, x):
    """Index of the tab that contains x, or None."""
    for i, (x0, x1) in enumerate(spans):
        if x0 <= x < x1:
            return i
    return None


class _Shape(tk.Canvas):
    """Shared drawing: a rounded face with centred text. The canvas is face height + SHADOW + 2 px tall for a button and
    a badge alike, so a button and a badge given the same height line up exactly.

    Attribute names here must not collide with tkinter's own (_w is the widget's Tcl path, also _name, master, tk,
    children): reusing _w for the width stopped the whole window from opening. tests/test_gui_widgets.py guards this."""

    def __init__(self, parent, text, *, bg, fg, font, height, padx, radius, min_width, reserve, border="", highlight=""):
        try:
            parent_bg = parent.cget("bg")
        except tk.TclError:
            parent_bg = "#000000"
        super().__init__(parent, bg=parent_bg, highlightthickness=0, bd=0)
        self._text, self._color, self._fg = str(text).strip(), bg, fg
        self._spec = font       # a font spec; no Tk font object is kept, the cards are redrawn on every scan
        self._face_h, self._padx, self._radius, self._min_w = height, padx, radius, min_width
        self._reserve = reserve
        self._border, self._highlight = border, highlight    # 1px outline colour; 1px lighter rim along the top edge
        self._hover = self._pressed = self._has_focus = False
        self._state = "normal"
        self._refit()

    # -- size and drawing -------------------------------------------------------
    def _refit(self):
        self._wpx = max(self._min_w, tkfont.Font(root=self, font=self._spec).measure(self._text) + 2 * self._padx)
        tk.Canvas.configure(self, width=self._wpx, height=self._face_h + self._reserve + 2)
        self._draw()

    def _face_colors(self):
        return self._color, self._fg, ""

    def _outline(self):
        return self._border

    def _rim(self):
        return self._highlight

    def _draw(self):
        self.delete("all")
        face, fg, edge = self._face_colors()
        dy = (SHADOW - 1) if (self._pressed and self._reserve) else 0   # a pressed button sinks onto its edge
        w, top, h = self._wpx, 1, self._face_h
        if edge and self._reserve:
            self.create_polygon(rounded_points(1, top + SHADOW, w - 1, top + SHADOW + h, self._radius),
                                smooth=True, fill=edge, outline="")
        rim = self._rim()
        if rim:
            self.create_polygon(rounded_points(1, top - 1, w - 1, top - 1 + h, self._radius), smooth=True, fill=rim,
                                outline="")
        self.create_polygon(rounded_points(1, top + dy, w - 1, top + dy + h, self._radius), smooth=True, fill=face,
                            outline="#ffffff" if self._has_focus else self._outline())
        self.create_text(w / 2, top + dy + h / 2, text=self._text, font=self._spec, fill=fg)

    # -- tk.Button-like API (text, bg, fg are what the app changes) -----------
    def configure(self, cnf=None, **kw):
        if cnf:
            kw = {**cnf, **kw}
        redraw = False
        if "text" in kw:
            self._text = str(kw.pop("text")).strip()
            redraw = True
            self._refit()
        for key, attr in (("bg", "_color"), ("fg", "_fg"), ("border", "_border")):
            if key in kw:
                setattr(self, attr, kw.pop(key))
                redraw = True
        if kw:
            tk.Canvas.configure(self, **kw)
        if redraw:
            self._draw()

    config = configure

    def cget(self, key):
        return {"text": self._text, "bg": self._color, "fg": self._fg, "border": self._border}.get(key) or tk.Canvas.cget(self, key)


class RoundBadge(_Shape):
    """Flat rounded status label (WARN, PASS ...). Not clickable, so it has no edge, hover or hand cursor."""

    def __init__(self, parent, text, *, bg, fg, font, height=22, padx=10, radius=RADIUS, min_width=0, reserve=0,
                 border=""):
        super().__init__(parent, text, bg=bg, fg=fg, font=font, height=height, padx=padx, radius=radius,
                         min_width=min_width, reserve=reserve, border=border)


class RoundButton(_Shape):
    """Raised rounded button. Hover lightens it, pressing sinks it, disabled greys it out and drops the hand cursor."""

    def __init__(self, parent, text, command=None, *, bg, fg, font, height=28, padx=14, radius=RADIUS,
                 min_width=0, state="normal", border="", highlight="", disabled=None):
        super().__init__(parent, text, bg=bg, fg=fg, font=font, height=height, padx=padx, radius=radius,
                         min_width=min_width, reserve=SHADOW, border=border, highlight=highlight)
        self._off_look = disabled    # optional {"face", "fg", "edge", "border"} used instead of the grey while disabled
        self._command = command
        self._state = state
        self._set_cursor()
        tk.Canvas.configure(self, takefocus=1)
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<ButtonPress-1>", self._on_press)
        self.bind("<ButtonRelease-1>", self._on_release)
        self.bind("<FocusIn>", lambda e: self._set_focus(True))
        self.bind("<FocusOut>", lambda e: self._set_focus(False))
        self.bind("<space>", lambda e: self.invoke())
        self.bind("<Return>", lambda e: self.invoke())
        self._draw()

    def _enabled(self):
        return self._state != "disabled"

    def _face_colors(self):
        if not self._enabled():
            look = self._off_look or {}
            return (look.get("face", DISABLED_FACE), look.get("fg", DISABLED_TEXT), look.get("edge", DISABLED_EDGE))
        face = shade(self._color, 0.9) if self._pressed else shade(self._color, 1.12) if self._hover else self._color
        return face, self._fg, shade(self._color, 0.55)

    def _outline(self):
        if not self._enabled() and self._off_look and "border" in self._off_look:
            return self._off_look["border"]
        return self._border

    def _rim(self):
        if not self._enabled():
            return (self._off_look or {}).get("highlight", "")     # a greyed button may keep a light top edge, so it still looks raised
        return self._highlight if not self._pressed else ""

    def _set_cursor(self):
        tk.Canvas.configure(self, cursor="hand2" if self._enabled() else "")

    def _set_focus(self, value):
        self._has_focus = value
        self._draw()

    def _on_enter(self, _e):
        self._hover = True
        self._draw()

    def _on_leave(self, _e):
        self._hover = self._pressed = False
        self._draw()

    def _on_press(self, _e):
        if self._enabled():
            self._pressed = True
            self._draw()

    def _on_release(self, e):
        was_pressed, self._pressed = self._pressed, False
        self._draw()
        if was_pressed and 0 <= e.x < self._wpx and 0 <= e.y < self._face_h + SHADOW + 2:
            self.invoke()

    def invoke(self):
        if self._enabled() and self._command:
            return self._command()

    def configure(self, cnf=None, **kw):
        if cnf:
            kw = {**cnf, **kw}
        if "command" in kw:
            self._command = kw.pop("command")
        state_changed = "state" in kw
        if state_changed:
            self._state = kw.pop("state")
            self._pressed = False
            self._set_cursor()
        if kw:
            super().configure(**kw)      # text, bg, fg ...: redraws
        elif state_changed:
            self._draw()

    config = configure

    def cget(self, key):
        if key == "state":
            return self._state
        if key == "command":
            return self._command
        return super().cget(key)



class TabBar(tk.Canvas):
    """Tab strip drawn on a Canvas. Tabs have rounded top corners; the selected one carries a purple accent cap and takes the
    colour of the content below it, so it reads as one piece with the page. Click, or Left/Right when it has focus."""

    TOP = 6   # px of bar colour above the tabs

    def __init__(self, parent, names, command=None, *, bar_bg, inactive_bg, active_bg, border, accent, fg, active_fg,
                 font, height=38, padx=18, gap=4, left=16, radius=8, accent_h=3, right_text="", right_fg=None,
                 right_font=None, right_margin=16):
        super().__init__(parent, bg=bar_bg, highlightthickness=0, bd=0, height=height, takefocus=1)
        self._tab_names = list(names)
        self._tab_command = command
        self._tab_sel = self._tab_names[0] if self._tab_names else None
        self._tab_hover = None
        self._tab_right = [str(right_text), right_fg or fg, right_font or font, right_margin]   # flat text, not clickable
        self._tab_style = dict(bar=bar_bg, inactive=inactive_bg, active=active_bg, border=border, accent=accent, fg=fg,
                               active_fg=active_fg, font=font, radius=radius, accent_h=accent_h, height=height)
        measure = tkfont.Font(root=self, font=font)
        widths = [measure.measure(n) + 2 * padx for n in self._tab_names]
        self._tab_spans = tab_layout(widths, gap, left)
        self._tab_cw = (self._tab_spans[-1][1] + left) if self._tab_spans else left
        self.bind("<ButtonPress-1>", self._tab_click)
        self.bind("<Motion>", self._tab_move)
        self.bind("<Leave>", self._tab_leave)
        self.bind("<Configure>", self._tab_resize)
        self.bind("<Left>", lambda e: self._tab_step(-1))
        self.bind("<Right>", lambda e: self._tab_step(1))
        self._draw()

    @property
    def selected(self):
        return self._tab_sel

    @property
    def right_text(self):
        return self._tab_right[0]

    def set_right_text(self, text):
        """Change the flat text at the right end of the strip (no click, no hover)."""
        self._tab_right[0] = str(text)
        self._draw()

    def select(self, name, notify=False):
        if name not in self._tab_names or name == self._tab_sel:
            return
        self._tab_sel = name
        self._draw()
        if notify and self._tab_command:
            self._tab_command(name)

    def _draw(self):
        st = self._tab_style
        h, r, top = st["height"], st["radius"], self.TOP
        bottom = h + r + 4          # below the visible area, so only the top corners show as rounded
        self.delete("all")
        self.create_line(0, h - 1, max(self._tab_cw, 1), h - 1, fill=st["border"])
        order = [i for i, n in enumerate(self._tab_names) if n != self._tab_sel]
        order += [i for i, n in enumerate(self._tab_names) if n == self._tab_sel]     # the selected tab is drawn last
        for i in order:
            x0, x1 = self._tab_spans[i]
            if self._tab_names[i] == self._tab_sel:
                self.create_polygon(rounded_points(x0, top, x1, bottom, r), smooth=True, fill=st["accent"], outline="")
                self.create_polygon(rounded_points(x0, top + st["accent_h"], x1, bottom, r), smooth=True,
                                    fill=st["active"], outline="")
                self.create_text((x0 + x1) / 2, (top + st["accent_h"] + h) / 2, text=self._tab_names[i],
                                 font=st["font"], fill=st["active_fg"])
            else:
                face = shade(st["inactive"], 1.25) if i == self._tab_hover else st["inactive"]
                self.create_polygon(rounded_points(x0, top, x1, bottom, r), smooth=True, fill=face, outline=st["border"])
                self.create_text((x0 + x1) / 2, (top + h) / 2, text=self._tab_names[i], font=st["font"], fill=st["fg"])
        text, colour, font, margin = self._tab_right
        if text:     # level with the tab labels, right edge on the same margin as the header buttons
            self.create_text(max(self._tab_cw, 1) - margin, (top + h) / 2, text=text, font=font, fill=colour, anchor="e")

    def _tab_resize(self, e):
        self._tab_cw = max(e.width, self._tab_spans[-1][1] if self._tab_spans else 0)
        self._draw()

    def _tab_click(self, e):
        i = tab_at(self._tab_spans, e.x)
        if i is not None:
            self.focus_set()
            self.select(self._tab_names[i], notify=True)

    def _tab_move(self, e):
        i = tab_at(self._tab_spans, e.x)
        if i != self._tab_hover:
            self._tab_hover = i
            clickable = i is not None and self._tab_names[i] != self._tab_sel
            tk.Canvas.configure(self, cursor="hand2" if clickable else "")
            self._draw()

    def _tab_leave(self, _e):
        if self._tab_hover is not None:
            self._tab_hover = None
            tk.Canvas.configure(self, cursor="")
            self._draw()

    def _tab_step(self, d):
        if self._tab_names:
            i = (self._tab_names.index(self._tab_sel) + d) % len(self._tab_names)
            self.select(self._tab_names[i], notify=True)


class AutoScrollbar(ttk.Scrollbar):
    """Vertical scrollbar that is packed only while the list is taller than the window, so the rows use the full width
    when everything fits. Call attach() with the pack options instead of pack()."""

    def __init__(self, parent, **kw):
        super().__init__(parent, **kw)
        self._sb_pack = None
        self._sb_shown = False

    def attach(self, **pack_options):
        self._sb_pack = pack_options
        self._sb_shown = False

    def set(self, lo, hi):
        show = needs_scrollbar(lo, hi)
        if self._sb_pack is not None and show != self._sb_shown:
            if show:
                self.pack(**self._sb_pack)
            else:
                self.pack_forget()
            self._sb_shown = show
        super().set(lo, hi)
