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
from gui_theme import COLORS, FONT_BODY, FONT_BTN, FONT_PAGE, FONT_ROW_TITLE, PAD, badge_colors, button_look
from gui_widgets import AutoScrollbar, RoundBadge, RoundButton

NAME = "AI Evidence"
BADGES = {"": ("NOT CHECKED", "WARN"), "confirmed": ("CONFIRMED", "PASS"), "disputed": ("DISPUTED", "FAIL")}
INTRO = ("When an AI tool acts with your permission, it writes down what you said. Check here that you really said it. "
         "Confirm makes it stronger evidence; Dispute means it does not count. Neither one undoes what was done.")


def _wrap(label):
    label.bind("<Configure>", lambda e, lbl=label: lbl.configure(wraplength=max(200, e.width - 4)))
    return label


class EvidenceTab:
    def __init__(self, root, frame, logger, router, scrollbar_style, log=None, clock=lambda: datetime.now().astimezone()):
        self.root, self.frame, self.logger, self._clock = root, frame, logger, clock
        self.log = log or approvals.ApprovalLog()
        self._report, self._busy, self._last_folder = "", False, ""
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
        self.summary = self._label(bar, "", bg="bg_toolbar")
        self.summary.pack(side="left")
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
        top = self.canvas.yview()[0]
        for w in self.rows.winfo_children():
            w.destroy()
        problem = self.log.problem()
        try:
            found = [] if problem else view.entries(self.log.rows(), self._clock())
        except OSError as exc:
            problem, found = f"the approvals log cannot be read ({type(exc).__name__})", []
        self.summary.configure(text=f"The approvals cannot be shown: {problem}." if problem else view.summary(found),
                               fg=badge_colors("FAIL")[2] if problem else COLORS["text_muted"])
        for entry in found[:view.SHOWN]:
            self._row(entry)
        self.root.update_idletasks()
        self.canvas.yview_moveto(top)

    def _row(self, entry):
        box = tk.Frame(self.rows, bg=COLORS["bg_content"], padx=PAD, pady=8)
        box.pack(fill="x")
        head = tk.Frame(box, bg=COLORS["bg_content"])
        head.pack(fill="x")
        text, status = BADGES.get(entry.review, BADGES[""])
        fill, border, color = badge_colors(status)
        RoundBadge(head, text, bg=fill, fg=color, border=border, font=FONT_BTN, height=22, padx=10, min_width=104).pack(side="left")
        self._label(head, entry.number, FONT_ROW_TITLE, "text_primary").pack(side="left", padx=(10, 0))
        for label, decision, kind in (("Dispute", "disputed", "danger"), ("Confirm", "confirmed", "primary")):       # packed from the right
            if entry.review != decision:
                self._button(head, label, lambda e=entry, d=decision: self.judge(e, d), kind).pack(side="right", padx=(8, 0))
        self._label(head, f"{entry.given}  |  {entry.state}").pack(side="left", padx=(12, 0))
        _wrap(self._label(box, f"\u201c{entry.words}\u201d" if entry.words else "No words were written down.", color="text_body")).pack(fill="x", pady=(4, 0))
        _wrap(self._label(box, f"Covers: {entry.covers}.  For: {entry.scope}.  Written down by: {entry.author}.")).pack(fill="x", pady=(2, 0))
        tk.Frame(self.rows, bg=COLORS["divider"], height=1).pack(fill="x")

    def judge(self, entry, decision):
        if decision == "disputed" and not messagebox.askyesno("Dispute this approval?", f"{entry.number}: you did not say this, or it was meant differently.\n\n"
                                                              "It will not count as a permission in the evidence report. You can confirm it again later.",
                                                              parent=self.root):
            return
        try:
            self.log.review(entry.number, decision)
        except (ValueError, RuntimeError, OSError) as exc:
            self.logger.warning(f"AI Evidence: {entry.number} was not changed ({type(exc).__name__})")
            messagebox.showwarning(NAME, f"Nothing was written: {exc}", parent=self.root)
            return
        self.logger.info(f"AI Evidence: {entry.number} {entry.review or 'not checked'} -> {decision}")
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
