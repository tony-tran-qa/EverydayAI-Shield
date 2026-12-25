"""The window with everything that waits for your signature, and with what you signed and can take back: tick, read, one PIN for all (logic: to_sign.py)."""
from __future__ import annotations

import tkinter as tk

import to_sign
from beside import beside
from gui_theme import COLORS, FONT_BODY, FONT_BTN, FONT_MONO, FONT_PAGE, FONT_ROW_TITLE, FONT_SECTION, PAD, STATE, button_look
from gui_widgets import AutoScrollbar, RoundButton

NAME = "Sign with one PIN"
SIZE, SMALLEST = "900x680", (760, 540)
ON, OFF, KEPT = "\u2611", "\u2610", "\u2713"
NOTE = ("Ticked: what only confirms something that is so already. Not ticked: what allows something new, or what does not add up; read it first. "
        "Click a line to read all of it. Only ticked lines are signed.")
LOOKING, WAITING = "Looking what waits...", "Waiting for Windows..."
IN_FORCE = "Signed, and it counts now"


class SignWindow:
    def __init__(self, root, modules, config, logger, on_close, scrollbar_style, first=""):
        """`on_close(was something changed)` is called once. `first`: the check whose lines stand at the top."""
        self.modules, self.config, self.logger, self._on_close, self.first = modules, config, logger, on_close, first
        self.waits, self.counts, self.ticked, self.selected, self.changed, self.busy = [], [], set(), None, False, ""
        self._build(root, scrollbar_style)
        self.look()

    # ---- layout

    def _label(self, parent, text="", font=FONT_BODY, color="text_muted", bg="bg_content"):
        return tk.Label(parent, text=text, font=font, fg=COLORS[color], bg=COLORS[bg], anchor="w", justify="left")

    def _button(self, parent, text, command, kind="secondary"):
        look = button_look(kind)
        return RoundButton(parent, text, command, bg=look["bg"], fg=look["fg"], highlight=look["highlight"], font=FONT_BTN, height=28, padx=14, state="disabled")

    def _wrapped(self, parent, **pack):
        label = self._label(parent)
        label.pack(fill="x", padx=PAD, **pack)
        label.bind("<Configure>", lambda e, lbl=label: lbl.configure(wraplength=max(200, e.width - 4)))
        return label

    def _build(self, root, scrollbar_style):
        win = self.win = tk.Toplevel(root)
        win.title(NAME)
        win.configure(bg=COLORS["bg_content"])
        win.geometry(SIZE)
        win.minsize(*SMALLEST)
        win.transient(root)
        self.place = self._label(win, LOOKING, FONT_PAGE, "text_primary")
        self.place.pack(side="top", fill="x", padx=PAD, pady=(12, 0))
        self.note = self._wrapped(win, side="top", pady=(4, 6))
        # the lower part is packed first, so a small window cuts the list and never the buttons
        bar = tk.Frame(win, bg=COLORS["bg_content"])
        bar.pack(side="bottom", fill="x", padx=PAD, pady=(6, 12))
        self.sign_btn = self._button(bar, "Sign", self.sign, "primary")
        self.sign_btn.pack(side="left")
        self.tick_btn = self._button(bar, "Tick this line", self.tick)
        self.tick_btn.pack(side="left", padx=(8, 0))
        self.no_btn = self._button(bar, "No", self.refuse)
        self.no_btn.pack(side="left", padx=(8, 0))
        self.back_btn = self._button(bar, "Take back", self.take_back)
        self.back_btn.pack(side="left", padx=(8, 0))
        close = self._button(bar, "Close", self.close)
        close.configure(state="normal")
        close.pack(side="right")
        self.said = self._wrapped(win, side="bottom", pady=(4, 0))
        self.text = tk.Text(win, height=11, font=FONT_MONO, bg=COLORS["bg_detail"], fg=COLORS["text_body"], relief="flat", wrap="word", state="disabled",
                            highlightthickness=1, highlightbackground=COLORS["divider"], padx=8, pady=6)
        self.text.pack(side="bottom", fill="x", padx=PAD, pady=(8, 0))
        area = tk.Frame(win, bg=COLORS["bg_content"])
        area.pack(side="top", fill="both", expand=True)
        canvas = self.canvas = tk.Canvas(area, bg=COLORS["bg_content"], highlightthickness=0, yscrollincrement=30, height=60)
        scroll = AutoScrollbar(area, orient="vertical", command=canvas.yview, style=scrollbar_style)
        self.rows = tk.Frame(canvas, bg=COLORS["bg_content"])
        self.rows.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        inner = canvas.create_window((0, 0), window=self.rows, anchor="nw")
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(inner, width=e.width))
        canvas.configure(yscrollcommand=scroll.set)
        canvas.pack(side="left", fill="both", expand=True)
        scroll.attach(side="right", fill="y")
        win.bind("<MouseWheel>", self._wheel)
        win.bind("<Escape>", lambda e: self.close())
        win.protocol("WM_DELETE_WINDOW", self.close)

    def _wheel(self, event):
        if event.widget is not self.text:                         # that one scrolls by itself
            self.canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")

    # ---- the list

    def look(self):
        """Ask every check what waits. Beside the window: tasks and scripts take some seconds."""
        self._work(LOOKING, lambda: to_sign.collect(self.modules, self.config, self.first), self._found)

    def look_again(self, first=""):
        """Something new may wait. Not while Windows asks for the PIN: what is signed now is what was shown."""
        self.first = first or self.first
        if not self.busy:
            self.look()

    def _found(self, result, problem):
        waits, self.counts, wrong = result or ([], [], [f"It could not be told what waits ({type(problem).__name__})"])
        seen = {(x.source, x.key) for x in self.waits}
        self.ticked = {(x.source, x.key) for x in waits if ((x.source, x.key) in self.ticked if (x.source, x.key) in seen else x.ticked)}       # after a no, what you ticked stays ticked
        self.waits = waits
        self.selected = next((x for x in [*waits, *self.counts] if self.selected and (x.source, x.key) == (self.selected.source, self.selected.key)), next(iter(waits), None))
        if wrong:
            self._say("\n".join(wrong), "warn")
        self._draw()

    def _draw(self):
        top = self.canvas.yview()[0]
        for w in self.rows.winfo_children():
            w.destroy()
        self.place.configure(text=self.busy or (f"{len(self.waits)} wait{'s' if len(self.waits) == 1 else ''} for your signature" if self.waits else "Nothing waits for your signature"))
        self.note.configure(text=NOTE if self.waits else "")
        group = None
        for line in self.waits:
            if line.group != group:
                group = line.group
                self._heading(group)
            self._row(line, True)
        if self.counts:
            self._heading(IN_FORCE)
        for line in self.counts:
            self._row(line, False)
        self._buttons()
        self._read(self.selected)
        self.win.update_idletasks()
        self.canvas.yview_moveto(top)

    def _heading(self, text):
        self._label(self.rows, text, FONT_SECTION, "text_primary").pack(fill="x", padx=PAD, pady=(10, 2))

    def _row(self, line, waits):
        """A line can be reached with the Tab key: Space ticks it, Return shows it."""
        bg = "bg_select" if line == self.selected else "bg_content"
        row = tk.Frame(self.rows, bg=COLORS[bg], padx=PAD, pady=3, cursor="hand2", takefocus=1, highlightthickness=1, highlightbackground=COLORS[bg], highlightcolor=COLORS["tab_accent"])
        row.pack(fill="x")
        box = self._label(row, KEPT if not waits else ON if (line.source, line.key) in self.ticked else OFF, FONT_ROW_TITLE, "text_primary", bg)
        box.pack(side="left", padx=(0, 8))
        title = self._label(row, line.title, color="text_body", bg=bg)
        title.pack(side="left", fill="x", expand=True)

        def show(_e=None):
            self.selected = line
            self._draw()

        def tick(_e=None):
            self.selected = line
            self.tick()
        for w in (row, title):
            w.bind("<Button-1>", show)
        box.bind("<Button-1>", tick)
        row.bind("<space>", tick)
        row.bind("<Return>", show)

    def _read(self, line):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", line.text if line else "")
        self.text.configure(state="disabled")

    def _buttons(self):
        chosen, one, free = len(self.ticked), self.selected, not self.busy
        self.sign_btn.configure(text=f"Sign the {chosen} ticked..." if chosen else "Nothing is ticked", state="normal" if chosen and free else "disabled")
        self.tick_btn.configure(text="Untick this line" if one and (one.source, one.key) in self.ticked else "Tick this line", state="normal" if free and one in self.waits else "disabled")
        self.no_btn.configure(state="normal" if free and one in self.waits and one.can_refuse else "disabled")
        self.back_btn.configure(state="normal" if free and one in self.counts else "disabled")

    def _say(self, text, state="ok"):
        self.said.configure(text=text, fg=STATE[state])

    # ---- the buttons

    def tick(self):
        """The line that is read now. Its button says what is so: a line that is read is not signed unless it is ticked."""
        if self.selected in self.waits and not self.busy:
            self.ticked ^= {(self.selected.source, self.selected.key)}
        self._draw()

    def _work(self, busy, work, done):
        self.busy = busy
        self._draw()

        def finished(result, problem):
            self.busy = ""
            if self.win.winfo_exists():
                done(result, problem)
        beside(self.win, work, finished)

    def sign(self):
        chosen = [x for x in self.waits if (x.source, x.key) in self.ticked]
        if self.busy or not chosen:
            return
        self._say(f"Windows asks for your PIN, finger or face now, once for all {len(chosen)}. If you do not see its window, look for it on the taskbar.")
        self.logger.info(f"{NAME}: {len(chosen)} thing(s): " + ", ".join(f"{x.source} {x.key}" for x in chosen))
        self._work(WAITING, lambda: to_sign.sign(self.modules, self.config, chosen), self._done)

    def refuse(self):
        self._decide("refuse")

    def take_back(self):
        self._decide("take_back")

    def _decide(self, what):
        line = self.selected
        if self.busy or line is None:
            return
        self.logger.info(f"{NAME}: {what.replace('_', ' ')}: {line.source} {line.key}")
        self._work("One moment...", lambda: to_sign.decide(self.modules, self.config, line, what), lambda result, problem: self._done((result[0], [result[1]]) if result else None, problem))

    def _done(self, result, problem):
        ok, lines = result or (False, [f"It stopped with {type(problem).__name__}."])
        self.changed = self.changed or ok
        (self.logger.info if ok else self.logger.warning)(f"{NAME}: {lines[0]}")
        self._say("\n".join(lines[:6]), "ok" if ok else "warn")
        self.look() if ok else self._draw()

    def close(self):
        if self.win.winfo_exists():
            self.win.destroy()
        done, self._on_close = self._on_close, None
        if done:
            done(self.changed)
