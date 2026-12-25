"""The AI Evidence tab: check the approvals an AI tool wrote down in your name, and make the AI Evidence Report with one button."""
from __future__ import annotations

import os
import threading
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox

import approvals
import evidence_view as view
import recovery
import review
import signed_approvals
from beside import beside
from gui_theme import COLORS, FONT_BODY, FONT_BTN, FONT_PAGE, FONT_ROW_TITLE, FONT_SECTION, HEADER_CONTROL_H, PAD, badge_colors, button_look
from gui_widgets import AutoScrollbar, Dropdown, RoundBadge, RoundButton
from own_signature.book import NotAsked

NAME = "AI Evidence"
BADGES = {"": ("TO CHECK", "WARN"), "confirmed": ("CONFIRMED", "PASS"), "signed": ("SIGNED", "PASS"), "disputed": ("DISPUTED", "FAIL"), "changed": ("CHANGED", "FAIL"),
          "differs": ("DIFFERS", "WARN")}
YES, NO, KNOW = "I said this", "I didn't say this", "I know about it"
INTRO = ("Each line is a receipt that an AI tool wrote: what you said, and what that allowed it to do. Shield compares it with Windows' own log. Only you know whether you said the words: answer line by line, or sign "
         "everything that waits at once, with one PIN. A line that was used for something else stays under To check until you say that you know about it. No answer gives a permission or undoes anything.")


def _wrap(label):
    label.bind("<Configure>", lambda e, lbl=label: lbl.configure(wraplength=max(200, e.width - 4)))
    return label


class EvidenceTab:
    def __init__(self, root, frame, logger, router, scrollbar_style, log=None, clock=lambda: datetime.now().astimezone(), book=None, sign=None, others=lambda: 0):
        """`sign()` opens the window with everything that waits for a signature. `others()`: how much of that is not on this page."""
        self.root, self.frame, self.logger, self._clock = root, frame, logger, clock
        self.log = log or approvals.ApprovalLog()
        self.book = book or signed_approvals.book_of(self.log)
        self._sign, self._others, self._asked = sign, others, False    # was Windows asked for the key already?
        self._report, self._busy, self._last_folder = "", False, ""
        self._clicked, self._shown_filter = {}, view.TO_CHECK          # days the owner folded or opened, until Shield closes
        self._build(router, scrollbar_style)

    # ---- layout

    def _button(self, parent, text, command, kind="secondary", height=24):
        look = button_look(kind)
        return RoundButton(parent, text, command, bg=look["bg"], fg=look["fg"], highlight=look["highlight"], font=FONT_BTN, height=height, padx=12)

    def _label(self, parent, text, font=FONT_BODY, color="text_muted", bg="bg_content"):
        return tk.Label(parent, text=text, font=font, fg=COLORS[color], bg=COLORS[bg], anchor="w", justify="left")

    def _build(self, router, scrollbar_style):
        head = tk.Frame(self.frame, bg=COLORS["bg_content"])
        head.pack(fill="x", padx=PAD, pady=(12, 4))
        self._label(head, NAME, FONT_PAGE, "text_primary").pack(side="left")
        self.make_btn = self._button(head, "Make report...", self.make_report, "primary", height=30)
        self.make_btn.pack(side="right")
        self.open_btn = self._button(head, "Open report", self.open_report, height=30)
        self.open_btn.configure(state="disabled")
        self.open_btn.pack(side="right", padx=(0, 8))
        self.sheet_btn = self._button(head, "Recovery sheet", self.recovery_sheet, height=30)
        self.sheet_btn.pack(side="right", padx=(0, 8))
        _wrap(self._label(self.frame, INTRO)).pack(fill="x", padx=PAD, pady=(0, 6))
        self.report_note = _wrap(self._label(self.frame, f"The report covers one project folder, last {view.DAYS} days. It is made on this PC and sent nowhere."))
        self.report_note.pack(fill="x", padx=PAD, pady=(0, 6))
        bar = tk.Frame(self.frame, bg=COLORS["bg_toolbar"], padx=PAD, pady=6)
        bar.pack(fill="x")
        self._label(bar, "Show:", bg="bg_toolbar").pack(side="left")
        self.filter = tk.StringVar(value=view.TO_CHECK)
        self.menu = tk.Menu(self.root, tearoff=0, bg=COLORS["bg_input"], fg=COLORS["text_primary"], activebackground=COLORS["bg_select"],
                            activeforeground=COLORS["text_primary"], selectcolor=COLORS["text_primary"], bd=0, font=FONT_BODY)
        Dropdown(bar, self.filter, self.menu, list(view.FILTERS), bg=COLORS["bg_input"], fg=COLORS["text_primary"], font=FONT_BODY,
                 border=COLORS["input_border"], height=HEADER_CONTROL_H).pack(side="left", padx=(8, 0))
        self.sign_btn = self._button(bar, "Sign...", lambda: self._sign(), "primary")
        self.sign_btn.pack(side="left", padx=(12, 0))
        self.summary = self._label(bar, "", bg="bg_toolbar")
        self.summary.pack(side="right")
        tk.Frame(self.frame, bg=COLORS["divider"], height=1).pack(fill="x")
        canvas = tk.Canvas(self.frame, bg=COLORS["bg_content"], highlightthickness=0, yscrollincrement=30)
        bar = AutoScrollbar(self.frame, orient="vertical", command=canvas.yview, style=scrollbar_style)
        self.rows = tk.Frame(canvas, bg=COLORS["bg_content"])
        self.rows.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        window = canvas.create_window((0, 0), window=self.rows, anchor="nw")
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(window, width=e.width))
        canvas.configure(yscrollcommand=bar.set)
        canvas.pack(side="left", fill="both", expand=True)
        bar.attach(side="right", fill="y")
        router.register(NAME, canvas)
        self.canvas = canvas

    # ---- approvals

    def refresh(self):
        top = self.canvas.yview()[0] * self.rows.winfo_height()       # in pixels: a line that leaves the list must not move the others
        for w in self.rows.winfo_children():
            w.destroy()
        problem = self.log.problem()
        try:
            rows = [] if problem else self.log.rows()
            found = view.entries(rows, self._clock(), self._signatures(rows), view.used())
        except OSError as exc:
            problem, found = f"the approvals log cannot be read ({type(exc).__name__})", []
        self.summary.configure(text=f"The approvals cannot be shown: {problem}." if problem else view.summary(found, self.filter.get()),
                               fg=badge_colors("FAIL")[2] if problem else COLORS["text_muted"])
        self._fill_menu(found)
        shown = view.matching(found, self.filter.get())[:view.SHOWN]
        if not shown and not problem:
            self._label(self.rows, view.empty_text(found, self.filter.get())).pack(fill="x", padx=PAD, pady=PAD)
        days = view.by_day(shown)
        is_open = view.open_days(days, f"{self._clock():%Y-%m-%d}", self._clicked)
        n = sum(not e.review for e in found) + self._others()
        self.sign_btn.configure(text=f"Sign ({n})..." if n else "Signatures...", state="normal" if self._sign else "disabled")
        for day, items in days:
            self._day(day, len(items), day in is_open)
            if day in is_open:
                for entry in items:
                    self._row(entry)
        self.root.update_idletasks()
        self.canvas.yview_moveto(top / max(1, self.rows.winfo_reqheight()))

    def _signatures(self, rows) -> dict:
        """{number: "signed" or "changed"}. Windows is never asked on the window's thread, it could take long: when nothing is known yet, that is done beside it, once, and the page is drawn again."""
        try:
            return signed_approvals.states(rows, self.book, ask=False)[0]
        except NotAsked:
            if not self._asked:
                self._asked = True
                beside(self.root, self.book.check, lambda _result, _problem: self.refresh())       # with a problem the page shows what is known
            return {}

    def _fill_menu(self, found):
        self.menu.delete(0, "end")
        for value, label in view.filter_labels(found).items():
            self.menu.add_radiobutton(label=label, variable=self.filter, value=value, command=self._on_filter)

    def _on_filter(self):
        if self.filter.get() != self._shown_filter:
            self.logger.info(f"AI Evidence: filter {self._shown_filter} -> {self.filter.get()}")
            self._shown_filter = self.filter.get()
        self.refresh()
        self.canvas.yview_moveto(0)

    def _day(self, day, count, is_open):
        """One line per day: click it, or press Enter or Space on it, to fold or open it."""
        bg = COLORS["bg_toolbar"]
        row = tk.Frame(self.rows, bg=bg, padx=PAD, pady=5, cursor="hand2", takefocus=1, highlightthickness=1, highlightbackground=bg, highlightcolor=COLORS["tab_accent"])
        row.pack(fill="x")
        parts = (self._label(row, "\u25be" if is_open else "\u25b8", FONT_SECTION, bg="bg_toolbar"), self._label(row, day, FONT_SECTION, "text_primary", "bg_toolbar"),
                 self._label(row, f"{count} approval(s)", bg="bg_toolbar"))
        for part in parts:
            part.pack(side="left", padx=(0, 8))

        def toggle(_e=None):
            self._clicked[day] = not is_open
            self.refresh()
        for w in (row, *parts):
            w.bind("<Button-1>", toggle)
        for key in ("<Return>", "<space>"):
            row.bind(key, toggle)
        tk.Frame(self.rows, bg=COLORS["divider"], height=1).pack(fill="x")

    def _row(self, entry):
        box = tk.Frame(self.rows, bg=COLORS["bg_content"], padx=PAD, pady=8)
        box.pack(fill="x")
        head = tk.Frame(box, bg=COLORS["bg_content"])
        head.pack(fill="x")
        text, status = BADGES.get(entry.stands, BADGES[""])
        fill, border, color = badge_colors(status)
        RoundBadge(head, text, bg=fill, fg=color, border=border, font=FONT_BTN, height=22, padx=10, min_width=104).pack(side="left")
        self._label(head, entry.number, FONT_ROW_TITLE, "text_primary").pack(side="left", padx=(10, 0))
        for label, decision, kind in ((NO, "disputed", "danger"), (YES, "confirmed", "primary")):       # packed from the right
            if entry.review != decision and not (entry.review == "signed" and decision == "confirmed"):
                self._button(head, label, lambda e=entry, d=decision: self.judge(e, d), kind).pack(side="right", padx=(8, 0))
        if entry.stands == "differs":
            self._button(head, KNOW, lambda e=entry: self.settle(e)).pack(side="right", padx=(8, 0))
        self._label(head, f"{entry.given}  |  {entry.state}").pack(side="left", padx=(12, 0))
        _wrap(self._label(box, f"\u201c{entry.words}\u201d" if entry.words else "No words were written down.", color="text_body")).pack(fill="x", pady=(4, 0))
        _wrap(self._label(box, f"Covers: {entry.covers}.  For: {entry.scope}.  Written down by: {entry.author}.")).pack(fill="x", pady=(2, 0))
        if entry.use.text:
            _wrap(self._label(box, entry.use.text, color="text_body" if entry.use.differs else "text_muted")).pack(fill="x", pady=(2, 0))
        tk.Frame(self.rows, bg=COLORS["divider"], height=1).pack(fill="x")

    def judge(self, entry, decision):
        if decision == "disputed" and not messagebox.askyesno("You didn't say this?", f"{entry.number}: you did not say this, or you meant something else.\n\n"
                                                              "It will not count as a permission in the evidence report. You can change your answer later: Show, Disputed.",
                                                              parent=self.root):
            return
        try:
            self.log.review(entry.number, decision)
        except (ValueError, RuntimeError, OSError) as exc:
            self.logger.warning(f"AI Evidence: {entry.number} was not changed ({type(exc).__name__})")
            messagebox.showwarning(NAME, f"Nothing was written: {exc}", parent=self.root)
            return
        self.logger.info(f"AI Evidence: {entry.number} {entry.review or 'to check'} -> {decision}")
        self.refresh()

    def settle(self, entry):
        """What an approval was used for besides: the owner says that he knows about it."""
        if not messagebox.askyesno("You know about it?", f"{entry.number} was also used for something else: {entry.use.differs}.\n\nThe command itself is shown on the card Command Approvals (Check and accept) for a day.\n\n"
                                   "Do you know what it was, and is it fine? It gives no permission: the next one is reported again.", parent=self.root):
            return
        try:
            view.settle(entry)
        except review.ReviewError as exc:
            self.logger.warning(f"AI Evidence: {entry.number} was not settled")
            messagebox.showwarning(NAME, f"Nothing was written: {exc}", parent=self.root)
            return
        self.logger.info(f"AI Evidence: {entry.number}: the owner knows about: {entry.use.differs}")
        self.refresh()

    # ---- report

    def make_report(self):
        if self._busy:
            return
        folder = filedialog.askdirectory(parent=self.root, title="Which project folder?", initialdir=self._last_folder or str(view.BASE_DIR), mustexist=True)
        if not folder:
            return
        self._busy, self._last_folder = True, folder
        self.make_btn.configure(state="disabled")
        self.report_note.configure(text="Making the report...")
        self.logger.info("AI Evidence: report started")
        threading.Thread(target=self._work, args=(folder,), daemon=True).start()

    def _work(self, folder):
        try:
            outcome = view.make_report(folder)
        except Exception as exc:                          # the button must come back whatever happened
            outcome = view.Outcome("", (f"No report was made ({type(exc).__name__}).",))
        try:
            self.root.after(0, lambda: self._finished(outcome))
        except (tk.TclError, RuntimeError):
            pass                                          # the window was closed meanwhile

    def _finished(self, outcome):
        self._busy = False
        self.make_btn.configure(state="normal")
        if outcome.path:
            self._report = outcome.path
            self.open_btn.configure(state="normal")
        self.report_note.configure(text="\n".join((*outcome.lines, *((f"Saved: {outcome.path}",) if outcome.path else ()))))
        self.logger.info("AI Evidence: report " + ("made" if outcome.path else "not made"))

    def recovery_sheet(self):
        """What to do when a sign-in may be stolen: make the page and show it."""
        try:
            path = recovery.make()
            os.startfile(str(path))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.logger.warning(f"AI Evidence: the recovery sheet was not made or not opened ({type(exc).__name__})")
            messagebox.showwarning(NAME, f"The recovery sheet could not be made or opened ({type(exc).__name__}).", parent=self.root)
            return
        self.logger.info("AI Evidence: recovery sheet made")

    def open_report(self):
        try:
            os.startfile(self._report)
        except OSError as exc:
            messagebox.showwarning(NAME, f"The report could not be opened ({type(exc).__name__}).", parent=self.root)
