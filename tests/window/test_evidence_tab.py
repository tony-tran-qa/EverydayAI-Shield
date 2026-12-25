"""The AI Evidence tab on a real (transparent) Tk window: nothing is cut off, and the buttons do what they say. The owner's log is never touched."""
import logging
import types
from datetime import datetime, timedelta

import pytest

tk = pytest.importorskip("tkinter")
import approvals                                                                    # noqa: E402
import evidence_tab as et                                                           # noqa: E402
import evidence_view as view                                                        # noqa: E402
from tests.support.window import walk  # noqa: E402

NOW = datetime(2026, 3, 10, 9).astimezone()


@pytest.fixture
def tab(root, shield, tmp_path, monkeypatch):                                       # noqa: F811
    box = types.SimpleNamespace(asked=[], warned=[], answer=True)
    monkeypatch.setattr(et.messagebox, "askyesno", lambda *a, **k: box.asked.append(a) or box.answer)
    monkeypatch.setattr(et.messagebox, "showwarning", lambda *a, **k: box.warned.append(a[1]))
    log = approvals.ApprovalLog(tmp_path / "a", clock=lambda: NOW)

    def build(count=2, width=1000, height=560):
        shield.ttk.Style().theme_use("clam")
        for n in range(count):
            log.give("word " * (40 * (n % 2) + 1), ["push", "send"], "a project " * (12 * (n % 2) + 1), 1)
        frame = tk.Frame(root)
        frame.pack(fill="both", expand=True)
        box.router = types.SimpleNamespace(register=lambda name, canvas: None)
        box.tab = et.EvidenceTab(root, frame, logging.getLogger("t"), box.router, shield.style_scrollbar(shield.ttk.Style()), log, lambda: NOW)
        root.geometry(f"{width}x{height}+0+0")
        root.update()
        box.tab.refresh()
        root.update()
        return box
    box.build, box.log = build, log
    return box


def buttons(parent, text):
    return [w for w in walk(parent) if type(w).__name__ == "RoundButton" and w.cget("text") == text]


@pytest.mark.parametrize("width", [800, 1020, 1600])
def test_nothing_is_cut_off(tab, width):
    t = tab.build(width=width).tab
    edge = t.frame.winfo_rootx() + t.frame.winfo_width()
    for w in walk(t.frame):
        if w.winfo_class() == "Label" or type(w).__name__ in ("RoundButton", "RoundBadge"):
            assert w.winfo_width() >= w.winfo_reqwidth() - 1 and w.winfo_height() >= w.winfo_reqheight() - 1, w.cget("text")
            assert w.winfo_rootx() + w.winfo_width() <= edge


@pytest.mark.parametrize("width", [800, 1020])
def test_the_four_tabs_and_the_last_scan_text_fit_the_smallest_window(root, shield, width):          # noqa: F811
    bar = shield.TabBar(root, shield.TAB_NAMES, bar_bg="#000000", inactive_bg="#000000", active_bg="#000000", border="#111111", accent="#222222", fg="#ffffff",
                        active_fg="#ffffff", font=shield.FONT_HEAD, right_text="Last scan: 2026-12-23 19:33:15", right_fg="#ffffff", right_font=shield.FONT_LABEL)
    bar.pack(fill="x")
    root.geometry(f"{width}x200+0+0")
    root.update()
    texts = [i for i in bar.find_all() if bar.type(i) == "text"]
    boxes = sorted(bar.bbox(i) for i in texts)
    assert len(boxes) == 5 and all(a[2] < b[0] for a, b in zip(boxes, boxes[1:])) and boxes[-1][2] <= width


def test_confirm_and_dispute(tab):
    t = tab.build().tab
    buttons(t.rows, et.YES)[0].invoke()
    assert tab.log.rows()[-1]["decision"] == "confirmed" and not tab.asked and "1 confirmed" in t.summary.cget("text")
    t.filter.set("Confirmed")
    t._on_filter()
    tab.answer = False
    buttons(t.rows, et.NO)[0].invoke()
    assert len(tab.asked) == 1 and len(tab.log.rows()) == 3
    tab.answer = True
    buttons(t.rows, et.NO)[0].invoke()
    assert approvals.reviews(tab.log.rows()) == {"A-0002": "disputed"}


@pytest.fixture
def signing(tab, monkeypatch):
    from own_signature.book import Book
    from tests.support.signing_stand_in import StandIn
    tab.told, tab.sure, tab.yes, tab.hello, tab.jobs = [], [], True, StandIn(), []
    monkeypatch.setattr(et.messagebox, "showinfo", lambda *a, **k: tab.told.append(a[1]))
    monkeypatch.setattr(et.messagebox, "askokcancel", lambda *a, **k: tab.sure.append(a[1]) or tab.yes)
    monkeypatch.setattr(et.threading, "Thread", lambda target, args, daemon: types.SimpleNamespace(start=lambda: tab.jobs.append(target)))
    t = tab.build(count=3).tab
    t.book = Book(tab.log.folder.parent / "signatures", tab.hello, lambda: NOW)
    return tab


def finish(tab, root):                                                              # noqa: F811
    import time
    tab.jobs.pop()()
    end = time.monotonic() + 5
    while tab.tab._signing and time.monotonic() < end:
        root.update()
        time.sleep(0.02)


def test_one_button_signs_all_open_lines(signing, root):                            # noqa: F811
    t = signing.tab
    assert t.sign_btn.cget("text") == "Sign these 3..."
    t.sign_btn.invoke()
    assert signing.told == [et.NO_KEY] and not signing.sure and not signing.jobs
    t.book.new_key()
    signing.yes = False
    t.sign_btn.invoke()
    assert "A-0001 to A-0003" in signing.sure[0] and not signing.jobs
    signing.yes = True
    t.sign_btn.invoke()
    t.sign()
    assert len(signing.jobs) == 1 and t.sign_btn.cget("text") == et.WAITING and t.sign_btn.cget("state") == "disabled"
    finish(signing, root)
    assert signing.told[-1] == "S-0001: 3 line(s) are signed." and t.sign_btn.cget("text") == "Nothing to sign" and "3 signed" in t.summary.cget("text") and not buttons(t.rows, et.YES)
    t.filter.set("Signed")
    t._on_filter()
    assert len(buttons(t.rows, et.NO)) == 3 and not buttons(t.rows, et.YES) and t.sign_btn.cget("state") == "disabled"


def test_a_folded_day_is_not_signed(signing, root):                                 # noqa: F811
    t = signing.tab
    day = next(w for w in walk(t.rows) if w.winfo_class() == "Label" and w.cget("text") == "2026-03-10")
    day.event_generate("<Button-1>")
    root.update()
    assert t.sign_btn.cget("text") == "Nothing to sign" and t.sign_btn.cget("state") == "disabled"


def test_a_signature_that_did_not_work_is_said(signing, root, monkeypatch):         # noqa: F811
    t = signing.tab
    t.book.new_key()
    signing.hello.seconds = 0.1
    t.sign_btn.invoke()
    finish(signing, root)
    assert "did not ask you" in signing.warned[-1] and t.sign_btn.cget("text") == "Sign these 3..."
    monkeypatch.setattr(et.signed_approvals, "sign", lambda *a: 1 / 0)
    t.sign_btn.invoke()
    finish(signing, root)
    assert "It stopped (ZeroDivisionError)" in signing.warned[-1]
    (t.book.folder / "keys.json").write_text("{")
    t.sign_btn.invoke()
    assert "keys.json cannot be read" in signing.warned[-1] and not signing.jobs


def test_the_page_keeps_its_place(tab, root):                                       # noqa: F811
    t = tab.build(count=12).tab
    t.canvas.yview_moveto(0.5)
    root.update()
    before = t.canvas.canvasy(0)
    assert before > 0
    buttons(t.rows, et.YES)[8].invoke()
    root.update()
    assert abs(t.canvas.canvasy(0) - before) <= 30 and len(buttons(t.rows, et.YES)) == 11


def test_older_days_are_folded_and_open_with_a_click(tab, root):                    # noqa: F811
    clock = types.SimpleNamespace(now=NOW - timedelta(days=2))
    tab.log._clock = lambda: clock.now
    tab.log.give("old", ["push"], "p", 1)
    clock.now = NOW
    t = tab.build(count=1).tab
    said = lambda: [w.cget("text") for w in walk(t.rows) if w.winfo_class() == "Label"]
    assert "2026-03-08" in said() and "A-0002" in said() and "A-0001" not in said()
    old = next(w for w in walk(t.rows) if w.winfo_class() == "Label" and w.cget("text") == "2026-03-08")
    old.event_generate("<Button-1>")
    root.update()
    assert "A-0001" in said() and "A-0002" in said()


def test_a_damaged_log_shows_no_approval_and_no_button(tab):
    t = tab.build().tab
    tab.log.path.write_text(tab.log.path.read_text(encoding="utf-8").replace("push", "pull"), encoding="utf-8")
    t.refresh()
    assert "cannot be shown" in t.summary.cget("text") and not buttons(t.rows, et.YES)


def test_a_write_that_fails_is_said(tab, monkeypatch):
    t = tab.build().tab
    monkeypatch.setattr(tab.log, "review", lambda *a: (_ for _ in ()).throw(RuntimeError("busy")))
    buttons(t.rows, et.YES)[0].invoke()
    assert tab.warned == ["Nothing was written: busy"]


def test_the_report_button(tab, monkeypatch, root):                                 # noqa: F811
    t = tab.build().tab
    made, opened, started = [], [], []
    monkeypatch.setattr(view, "make_report", lambda folder: made.append(folder) or view.Outcome("C:/r.html", ("1. Which?  SHOWN",)))
    monkeypatch.setattr(et.os, "startfile", opened.append, raising=False)
    monkeypatch.setattr(et.threading, "Thread", lambda target, args, daemon: types.SimpleNamespace(start=lambda: started.append((target, args))))
    monkeypatch.setattr(et.filedialog, "askdirectory", lambda **k: "")
    t.make_btn.invoke()
    assert not started and t.make_btn.cget("state") == "normal" and t.open_btn.cget("state") == "disabled"
    monkeypatch.setattr(et.filedialog, "askdirectory", lambda **k: "C:/p")
    t.make_btn.invoke()
    t.make_report()
    assert len(started) == 1 and t.make_btn.cget("state") == "disabled"
    started[0][0](*started[0][1])
    root.update()
    assert made == ["C:/p"] and "Saved: C:/r.html" in t.report_note.cget("text") and t.make_btn.cget("state") == "normal"
    t.open_btn.invoke()
    assert opened == ["C:/r.html"]


def test_the_recovery_sheet_button(tab, monkeypatch, tmp_path):
    t = tab.build().tab
    opened = []
    monkeypatch.setattr(et.os, "startfile", opened.append, raising=False)
    monkeypatch.setattr(et.recovery, "make", lambda: tmp_path / "sheet.html")
    t.sheet_btn.invoke()
    assert opened == [str(tmp_path / "sheet.html")] and not tab.warned
    monkeypatch.setattr(et.recovery, "make", lambda: (_ for _ in ()).throw(PermissionError()))
    t.sheet_btn.invoke()
    assert len(opened) == 1 and tab.warned == ["The recovery sheet could not be made or opened (PermissionError)."]


def test_a_failed_report_gives_the_button_back(tab, monkeypatch, root):             # noqa: F811
    t = tab.build().tab
    monkeypatch.setattr(view, "make_report", lambda folder: 1 / 0)
    t._work("C:/p")
    root.update()
    assert t.report_note.cget("text") == "No report was made (ZeroDivisionError)." and t.make_btn.cget("state") == "normal" and t.open_btn.cget("state") == "disabled"


def test_what_shield_saw_itself_stands_under_the_approval(tab, monkeypatch):
    box = tab.build(1)
    assert not any("Self-check" in str(w.cget("text")) for w in walk(box.tab.rows) if w.winfo_class() == "Label")
    monkeypatch.setattr(view, "used", lambda: {"A-0001": ("Self-check: used once, last 2026-03-10 09:05. NOT AS WRITTEN: expired.", False)})
    box.tab.refresh()
    said = [w for w in walk(box.tab.rows) if w.winfo_class() == "Label" and "Self-check" in str(w.cget("text"))]
    assert len(said) == 1 and "NOT AS WRITTEN: expired" in said[0].cget("text")


def test_a_line_that_shield_checked_itself_leaves_the_list_and_has_its_own_badge(tab, monkeypatch):
    box = tab.build(1)
    monkeypatch.setattr(view, "UNDONE_EASILY", {"push", "delete", "send", "install", "service"})
    monkeypatch.setattr(view, "used", lambda: {"A-0001": ("Self-check: used once.", True)})
    box.tab.refresh()
    said = lambda: " ".join(str(w.cget("text")) for w in walk(box.tab.rows) if w.winfo_class() == "Label")
    assert "A-0001" not in said() and "Nothing to check" in said() and "1 self-checked" in box.tab.summary.cget("text")
    box.tab.filter.set(view.SELF)
    box.tab._on_filter()
    assert "A-0001" in said()
