"""Layout helpers shared by the tool pages of EverydayAI-Handler (the same grid rules on every page).

  hairline()      1px full-width divider
  intro_banner()  title, wrapped description and an optional info line, full width
  make_button()   rounded button in the primary / danger / secondary look
  make_field()    entry, drop-down or spin box: one height (28px), one 1px border, accent border while it has focus
  TwoPanelForm    left and right panel: true 50/50 split, 32px gutter with a 1px divider, labels in a fixed column
  DataTable       full-width table with a header row, 1px row dividers and click-to-select rows

Sections run edge to edge (no side margin); the text inside them keeps a 16px margin."""
import tkinter as tk
from tkinter import ttk

from gui_theme import (COLORS, FIELD_H, GUTTER, LABEL_COL, PAD, ROW_PAD, FONT_BODY, FONT_BTN, FONT_PAGE, FONT_SECTION,
                       button_look)
from gui_widgets import RoundButton

COMBO_STYLE = "Handler.TCombobox"


class FieldPad(tk.Frame):
    """The inside of a field. The window's tidy-up pass skips widgets that sit in one, so their height stays exact."""


def hairline(parent, color=None, **pack_options):
    """A 1px divider across the full width."""
    line = tk.Frame(parent, bg=color or COLORS["divider"], height=1)
    line.pack(fill="x", **pack_options)
    return line


def wrap_to_width(label, margin=2 * PAD):
    """Re-wrap a label's text to its width whenever the window is resized."""
    label.bind("<Configure>", lambda e, lbl=label: lbl.configure(wraplength=max(200, e.width - margin)), add="+")


def intro_banner(parent, title, text, info_var=None):
    """Full-width banner at the top of a tool page. Returns (frame, info_label)."""
    bg = COLORS["bg_toolbar"]
    box = tk.Frame(parent, bg=bg)
    box.pack(fill="x")
    tk.Label(box, text=title, font=FONT_PAGE, fg=COLORS["text_primary"], bg=bg, anchor="w").pack(fill="x", padx=PAD, pady=(12, 2))
    body = tk.Label(box, text=text, font=FONT_BODY, fg=COLORS["text_muted"], bg=bg, anchor="w", justify="left", wraplength=900)
    body.pack(fill="x", padx=PAD)
    wrap_to_width(body)
    info = None
    if info_var is not None:
        info = tk.Label(box, textvariable=info_var, font=FONT_BODY, fg=COLORS["text_body"], bg=bg, anchor="w",
                        justify="left", wraplength=900)
        info.pack(fill="x", padx=PAD, pady=(10, 0))
        wrap_to_width(info)
    tk.Frame(box, bg=bg, height=12).pack(fill="x")
    hairline(parent)
    return box, info


def make_button(parent, text, command, kind="secondary", *, min_width=0, stretch=False, height=FIELD_H, font=FONT_BTN):
    """Rounded button. kind: 'primary' (purple), 'danger' (red) or 'secondary' (dark, 1px border)."""
    look = button_look(kind)
    return RoundButton(parent, text, command, bg=look["bg"], fg=look["fg"], highlight=look["highlight"],
                       border=look["border"], font=font, height=height, padx=14, min_width=min_width, stretch=stretch)


def make_field(parent, kind, variable, *, values=(), low=0, high=100, font=FONT_BODY):
    """(box, widget): `box` is what you grid; `widget` is the entry, combobox or spinbox inside it.
    The box is exactly FIELD_H high and carries a 1px border that turns purple while the widget has focus."""
    c = COLORS
    box = tk.Frame(parent, bg=c["input_border"], height=FIELD_H)
    box.pack_propagate(False)
    pad = FieldPad(box, bg=c["bg_input"])
    pad.pack(fill="both", expand=True, padx=1, pady=1)
    if kind == "combo":
        widget = ttk.Combobox(pad, textvariable=variable, values=list(values), state="readonly", font=font, style=COMBO_STYLE)
        widget.pack(fill="both", expand=True)
    elif kind == "spin":
        widget = tk.Spinbox(pad, from_=low, to=high, textvariable=variable, font=font, bg=c["bg_input"], fg=c["text_primary"],
                            insertbackground=c["text_primary"], relief="flat", bd=0, highlightthickness=0,
                            buttonbackground=c["bg_input"])
        widget.pack(fill="both", expand=True, padx=(8, 0))
    else:
        widget = tk.Entry(pad, textvariable=variable, font=font, bg=c["bg_input"], fg=c["text_primary"],
                          insertbackground=c["text_primary"], relief="flat", bd=0, highlightthickness=0)
        widget.pack(fill="x", expand=True, padx=8)
    widget.bind("<FocusIn>", lambda e: box.configure(bg=c["tab_accent"]), add="+")
    widget.bind("<FocusOut>", lambda e: box.configure(bg=c["input_border"]), add="+")
    return box, widget


class Panel:
    """One half of a two-column form: a heading, label/field rows and a bar of equal buttons. Labels sit in a fixed column
    and the fields share the rest, so the left and right panel line up edge for edge."""

    def __init__(self, parent, title, bg=None):
        self.bg = bg or COLORS["bg_content"]
        self.frame = tk.Frame(parent, bg=self.bg)
        self.frame.columnconfigure(0, minsize=LABEL_COL)
        self.frame.columnconfigure(1, weight=1, uniform="input")
        tk.Label(self.frame, text=title, font=FONT_SECTION, fg=COLORS["text_primary"], bg=self.bg, anchor="w").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, ROW_PAD))
        self._next = 1

    def row(self, label, kind, variable, **options):
        """Add `label` + a field; returns the entry, combobox or spinbox."""
        tk.Label(self.frame, text=label, font=FONT_BODY, fg=COLORS["text_muted"], bg=self.bg, anchor="w").grid(
            row=self._next, column=0, sticky="w", pady=ROW_PAD)
        box, widget = make_field(self.frame, kind, variable, **options)
        box.grid(row=self._next, column=1, sticky="ew", pady=ROW_PAD)
        self._next += 1
        return widget

    def buttons(self, specs):
        """specs: [(text, command, kind), ...]. One bar spanning label edge to field edge; equal widths, 8px gaps."""
        bar = tk.Frame(self.frame, bg=self.bg)
        bar.grid(row=self._next, column=0, columnspan=2, sticky="ew", pady=(ROW_PAD + 4, 0))
        self._next += 1
        made = []
        for i, (text, command, kind) in enumerate(specs):
            bar.columnconfigure(i, weight=1, uniform="btn")
            btn = make_button(bar, text, command, kind, stretch=True)
            btn.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 4, 0 if i == len(specs) - 1 else 4))
            made.append(btn)
        return made


class TwoPanelForm:
    """Two panels side by side: 50/50, PAD outside, a GUTTER between them with a 1px vertical divider in the middle."""

    def __init__(self, parent, left_title, right_title, bg=None):
        self.bg = bg or COLORS["bg_content"]
        self.frame = tk.Frame(parent, bg=self.bg)
        self.frame.columnconfigure(0, weight=1, uniform="panel")
        self.frame.columnconfigure(1, minsize=GUTTER)
        self.frame.columnconfigure(2, weight=1, uniform="panel")
        self.left = Panel(self.frame, left_title, self.bg)
        self.right = Panel(self.frame, right_title, self.bg)
        self.left.frame.grid(row=0, column=0, sticky="nsew", padx=(PAD, 0), pady=14)
        tk.Frame(self.frame, bg=COLORS["divider"], width=1).grid(row=0, column=1, sticky="ns", pady=0)
        self.right.frame.grid(row=0, column=2, sticky="nsew", padx=(0, PAD), pady=14)


class DataTable(tk.Frame):
    """Header row plus rows of text on one grid, so every column lines up. 1px dividers between rows, PAD at both ends of
    each row. columns: [(key, title, minsize, weight)]. Clicking a row selects it and calls on_select(values)."""

    def __init__(self, parent, columns, on_select=None):
        c = COLORS
        super().__init__(parent, bg=c["bg_content"])
        self._columns = list(columns)
        self._on_select = on_select
        self._rows = []          # [(values, [cell labels])]
        self._selected = None
        for i, (_key, _title, minsize, weight) in enumerate(self._columns):
            self.columnconfigure(i, minsize=minsize, weight=weight, uniform="grow" if weight else "")
        for i, (_key, title, _m, _w) in enumerate(self._columns):
            self._cell(0, i, title, c["bg_toolbar"], c["text_muted"], FONT_BTN)
        tk.Frame(self, bg=c["divider"], height=1).grid(row=1, column=0, columnspan=len(self._columns), sticky="ew")
        self._first_row = 2

    def _cell(self, row, col, text, bg, fg, font):
        last = len(self._columns) - 1
        label = tk.Label(self, text=text, font=font, fg=fg, bg=bg, anchor="w", justify="left",
                         padx=PAD if col in (0, last) else 8, pady=6)
        label.grid(row=row, column=col, sticky="nsew")
        return label

    def set_rows(self, rows, colors=None):
        """rows: list of tuples (one value per column). colors: optional list of {column key: text colour} per row."""
        c = COLORS
        for _values, cells in self._rows:
            for label in cells:
                label.destroy()
        for w in [w for w in self.grid_slaves() if int(w.grid_info()["row"]) >= self._first_row]:
            w.destroy()                                   # the old dividers
        self._rows, self._selected = [], None
        for r, values in enumerate(rows):
            overrides = (colors[r] if colors and r < len(colors) else None) or {}
            cells = []
            for col, (key, _t, _m, _w) in enumerate(self._columns):
                label = self._cell(self._first_row + 2 * r, col, values[col], c["bg_content"],
                                   overrides.get(key, c["text_body"]), FONT_BODY)
                label.bind("<Button-1>", lambda e, i=r: self.select(i), add="+")
                cells.append(label)
            tk.Frame(self, bg=c["divider"], height=1).grid(row=self._first_row + 2 * r + 1, column=0,
                                                          columnspan=len(self._columns), sticky="ew")
            self._rows.append((tuple(values), cells))

    def select(self, index):
        c = COLORS
        for i, (_values, cells) in enumerate(self._rows):
            for label in cells:
                label.configure(bg=c["bg_select"] if i == index else c["bg_content"])
        self._selected = index
        if self._on_select and 0 <= index < len(self._rows):
            self._on_select(self._rows[index][0])

    @property
    def selected(self):
        return self._rows[self._selected][0] if self._selected is not None else None

    @property
    def rows(self):
        return [values for values, _cells in self._rows]
