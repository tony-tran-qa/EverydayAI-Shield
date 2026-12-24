"""The check and accept window: one finding per page, its full text, a reason, and an Accept button (logic: review.py)."""
from __future__ import annotations

import tkinter as tk

import review
from gui_theme import COLORS, FONT_BODY, FONT_BTN, FONT_MONO, FONT_PAGE, FONT_ROW_TITLE, PAD, STATE, button_look
from gui_widgets import RoundButton

SIZE, SMALLEST = "820x600", (700, 480)
WORDS = {"accept": "Accept", "refuse": "Refuse", "reason": "Reason (needed):", "accept_needs_reason": True, "ask": "Is this yours? Then type a reason and accept it. If you do not know it, do not accept it: find out first where it came from."}


class ReviewWindow:
    def __init__(self, root, name, items, accept, logger, on_close, refuse=None, words=None):
        """`accept(item, reason)` writes the acceptance, `refuse(item, reason)` the opposite when it is offered; `on_close(number changed)` is called once.
        `words` changes the texts: ask, accept, refuse, reason, accept_needs_reason."""
        self._refuse, self.words = refuse, {**WORDS, **(words or {})}
        self.items, self._accept, self.logger, self._on_close = list(items), accept, logger, on_close
        self.name, self.at, self.done, self.count = name, 0, {}, 0
        self._build(root)
        self._show()

    def _label(self, parent, text="", font=FONT_BODY, color="text_muted"):
        return tk.Label(parent, text=text, font=font, fg=COLORS[color], bg=COLORS["bg_content"], anchor="w", justify="left")

    def _button(self, parent, text, command, kind="secondary"):
        look = button_look(kind)
        return RoundButton(parent, text, command, bg=look["bg"], fg=look["fg"], highlight=look["highlight"], font=FONT_BTN, height=28, padx=14)

    def _build(self, root):
        win = self.win = tk.Toplevel(root)
        win.title(f"Check and accept: {self.name}")
        win.configure(bg=COLORS["bg_content"])
        win.geometry(SIZE)
        win.minsize(*SMALLEST)
        win.transient(root)
        head = tk.Frame(win, bg=COLORS["bg_content"])
        head.pack(side="top", fill="x", padx=PAD, pady=(12, 0))
        self.place = self._label(head, font=FONT_PAGE, color="text_primary")
        self.place.pack(side="left")
        self.next_btn = self._button(head, "Next", lambda: self.go(1))
        self.next_btn.pack(side="right")
        self.back_btn = self._button(head, "Back", lambda: self.go(-1))
        self.back_btn.pack(side="right", padx=(0, 8))
        # the lower part is packed first, so a small window cuts the text box and never the buttons
        bar = tk.Frame(win, bg=COLORS["bg_content"])
        bar.pack(side="bottom", fill="x", padx=PAD, pady=(6, 12))
        self.accept_btn = self._button(bar, self.words["accept"], self.accept, "primary")
        self.accept_btn.pack(side="left")
        self.refuse_btn = self._button(bar, self.words["refuse"], self.refuse)
        if self._refuse:
            self.refuse_btn.pack(side="left", padx=(8, 0))
        self.copy_btn = self._button(bar, "Copy text", self.copy)
        self.copy_btn.pack(side="left", padx=(8, 0))
        self._button(bar, "Close", self.close).pack(side="right")
        self.said = self._wrapped(win, side="bottom", pady=(4, 0))
        line = tk.Frame(win, bg=COLORS["bg_content"])
        line.pack(side="bottom", fill="x", padx=PAD, pady=(8, 0))
        self._label(line, self.words["reason"], color="text_body").pack(side="left")
        self.reason = tk.StringVar()
        self.entry = tk.Entry(line, textvariable=self.reason, font=FONT_BODY, bg=COLORS["bg_input"], fg=COLORS["text_primary"], relief="flat",
                              insertbackground=COLORS["text_primary"], highlightthickness=1, highlightbackground=COLORS["input_border"], highlightcolor=COLORS["tab_accent"])
        self.entry.pack(side="left", fill="x", expand=True, padx=(8, 0), ipady=4)
        self.entry.bind("<Return>", lambda e: self.accept())
        self.note = self._wrapped(win, side="bottom", pady=(8, 0))
        self.title = self._wrapped(win, FONT_ROW_TITLE, "text_primary", pady=(10, 4))
        self.facts = tk.Frame(win, bg=COLORS["bg_content"])
        self.facts.pack(side="top", fill="x", padx=PAD)
        self.facts.grid_columnconfigure(1, weight=1)
        self.text = tk.Text(win, height=6, font=FONT_MONO, bg=COLORS["bg_detail"], fg=COLORS["text_body"], relief="flat", wrap="word", state="disabled",
                            highlightthickness=1, highlightbackground=COLORS["divider"], padx=8, pady=6)
        self.text.pack(side="top", fill="both", expand=True, padx=PAD, pady=(8, 0))
        win.bind("<Escape>", lambda e: self.close())
        win.protocol("WM_DELETE_WINDOW", self.close)

    def _wrapped(self, parent, font=FONT_BODY, color="text_muted", **pack):
        label = self._label(parent, font=font, color=color)
        label.pack(fill="x", padx=PAD, **pack)
        label.bind("<Configure>", lambda e, lbl=label: lbl.configure(wraplength=max(200, e.width - 4)))
        return label

    # ---- pages

    def item(self):
        return self.items[self.at] if self.items else None

    def go(self, step):
        self.at = min(max(self.at + step, 0), len(self.items) - 1)
        self._show()

    def _show(self):
        item = self.item()
        for w in self.facts.winfo_children():
            w.destroy()
        state = self.done.get(item.key, "") if item else ""
        self.place.configure(text=f"{self.at + 1} of {len(self.items)}" + (f"   {state}" if state else "") if item else "Nothing to check")
        self.title.configure(text=item.title if item else "")
        for n, (label, text) in enumerate(item.facts if item else ()):
            self._label(self.facts, label).grid(row=n, column=0, sticky="nw", padx=(0, 12), pady=1)
            value = self._label(self.facts, text, color="text_body")
            value.grid(row=n, column=1, sticky="we", pady=1)
            value.bind("<Configure>", lambda e, lbl=value: lbl.configure(wraplength=max(200, e.width - 4)))
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", item.text if item else "")
        self.text.configure(state="disabled")
        open_ = bool(item) and not item.why_not and not state
        can_refuse = bool(item) and bool(self._refuse) and bool(item.refuse) and not state
        self.note.configure(text="" if not item or state else item.why_not or f"{self.words['ask']}\n{self.words['accept']}: {item.effect}")
        self.reason.set("")
        self.entry.configure(state="normal" if open_ or can_refuse else "disabled")
        self.refuse_btn.configure(state="normal" if can_refuse else "disabled")
        self.accept_btn.configure(state="normal" if open_ else "disabled")
        self.copy_btn.configure(state="normal" if item and item.text else "disabled")
        self.back_btn.configure(state="normal" if self.at > 0 else "disabled")
        self.next_btn.configure(state="normal" if self.at < len(self.items) - 1 else "disabled")

    def _say(self, text, color=COLORS["text_muted"]):
        self.said.configure(text=text, fg=color)

    def accept(self):
        item = self.item()
        if item is not None and not item.why_not and item.key not in self.done:
            self._decide(item, self._accept, "Accepted" if self.words["accept"] == "Accept" else self.words["accept"])

    def refuse(self):
        item = self.item()
        if item is not None and self._refuse and item.refuse and item.key not in self.done:
            self._decide(item, self._refuse, self.words["refuse"])

    def _decide(self, item, write, said):
        try:
            new = write(item, self.reason.get())
        except review.ReviewError as exc:
            self._say(str(exc), STATE["warn"])
            self.logger.info(f"Check and accept: {self.name}: {item.key[:80]}: not done: {exc}")
            self.entry.focus_set()
            return
        self.done[item.key] = said
        self.count += 1
        self.logger.info(f"Check and accept: {self.name}: {item.key[:80]}: {said}, reason: {' '.join(self.reason.get().split())[:300]}" + ("" if new else " (it was so already)"))
        left = [n for n, i in enumerate(self.items) if (not i.why_not or (self._refuse and i.refuse)) and i.key not in self.done]
        if left:
            self.at = next((n for n in left if n > self.at), left[0])
        self._show()
        self._say(f"{said}: done. {len(left)} more to look at." if left else f"{said}: done. That was the last one. Close this window: Shield then scans again.", STATE["ok"])

    def copy(self):
        try:
            self.win.clipboard_clear()
            self.win.clipboard_append(self.item().text)
            self._say("Copied.")
        except tk.TclError:
            self._say("Could not copy to the clipboard.", STATE["warn"])

    def close(self):
        if self.win.winfo_exists():
            self.win.destroy()
        done, self._on_close = self._on_close, None
        if done:
            done(self.count)
