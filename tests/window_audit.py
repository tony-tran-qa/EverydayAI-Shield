"""Window audit: builds the real EverydayAI-Shield window on a strict stand-in for Tk (no display) and fires every control:
Scan Now, tabs, Show details, Reviewed, Acknowledge, Acknowledge All, scrolling, Configure, Live Log, Add Check, window close.
It checks options, wiring and logic, not how things look. Run: python tests/window_audit.py (exit code 1 on any failure)."""
import sys, types, logging, tempfile, os, importlib.util, traceback, json
from pathlib import Path
HERE = Path(__file__).resolve().parent
PROJECT = str(HERE.parent)
sys.path[:0] = [str(HERE), PROJECT]
import strict_tk as fake_full
tk = fake_full.install()
from tkinter import messagebox
from engine import CheckResult
from history import History

RESULTS, FAILS = [], []
def check(name):
    def deco(fn):
        try:
            fn(); RESULTS.append(name)
        except Exception as e:
            FAILS.append((name, "".join(traceback.format_exception_only(type(e), e)).strip(), traceback.format_exc().splitlines()[-4:-1]))
        return fn
    return deco

tmp = tempfile.mkdtemp()
spec = importlib.util.spec_from_file_location("shield_audit", PROJECT + "/everydayai-shield.py")
shield = importlib.util.module_from_spec(spec); spec.loader.exec_module(shield)

# ---- stand-ins for the parts that are not the GUI
class Waiting:
    def __init__(self): self.calls = 0
    def acknowledge(self, config): self.calls += 1; return ["Claude 1 -> 2 acknowledged"]
def R(cid, status, sev="MEDIUM", msg=None, details=(), fix=""):
    return CheckResult(cid, status, sev, msg or f"{cid} message", list(details), remediation=fix)
def scenario():
    return [R("claude_code_permissions", "FAIL", "HIGH", "1 high-risk configuration(s) detected", ["running as Administrator"], "Run without admin"),
            R("mcp_injection_exposure", "WARN-RISK", "HIGH", "known MCP risk", ["Windows-MCP enabled"]),
            R("browser_extension_audit", "WARN", "MEDIUM", "12 extension(s) with notable permissions", ["JSON Viewer <all_urls>"]),
            R("claude_desktop_update", "WARN", "MEDIUM", "Claude updated 1 -> 2", ["updated"]),
            R("nmap_health", "ERROR", "CRITICAL", "nmap failed", ["not installed"]),
            R("ollama_exposure", "PASS", "LOW", "ok"), R("clipboard_exfil", "PASS", "LOW", "empty"),
            R("env_secrets_exposure", "PASS", "CRITICAL", "none"), R("mcp_package_integrity", "PASS", "HIGH", "ok"),
            R("startup_items", "SKIP", "LOW", "skipped"), R("weird_check", "WEIRD", "ODD", "unknown status")]
class FakeTray:
    def __init__(self, app): self.updates, self.icon, self.started = [], None, False
    def start(self): self.started = True
    def update(self, status, count=0): self.updates.append((status, count))
class FakeRegistry:
    def __init__(self, *a): self._checks = {"claude_desktop_update": Waiting()}; self.check_ids = list(self._checks); self.reloaded = 0
    def reload(self): self.reloaded += 1
class FakeEngine:
    def __init__(self, registry, config, logger):
        self.registry, self.config, self.history, self.callbacks = registry, config, None, []
        self.interval, self.last_results, self.last_scan_time, self.overall_status = 60, [], None, "UNKNOWN"
        self.runs, self.stopped, self.results = 0, False, scenario()
    def add_callback(self, cb): self.callbacks.append(cb)
    def start(self): pass
    def stop(self): self.stopped = True
    def run_now(self):
        self.runs += 1
        res = self.results
        self.history.record(res)
        order = ["FAIL", "ERROR", "WARN-RISK", "WARN", "PASS"]
        self.overall_status = next((s for s in order if any(r.status == s for r in res)), "PASS")
        self.last_results, self.last_scan_time = res, "2026-12-22 15:55:00"
        for cb in self.callbacks: cb(res)
saved = []
class Cap(logging.Handler):
    def __init__(self): super().__init__(); self.lines = []
    def emit(self, r): self.lines.append(r.levelname + ": " + r.getMessage())
cap = Cap()
logger = logging.getLogger("EverydayAI-Shield"); logger.setLevel(logging.DEBUG); logger.addHandler(cap)
config = {"scan_interval_seconds": 180, "log_retention_days": 30,
          "checks": {"claude_code_permissions": {"enabled": True, "severity": "HIGH", "description": "perms"},
                     "claude_desktop_update": {"enabled": True, "severity": "MEDIUM", "description": "update"}}}
shield.TrayIcon = FakeTray; shield.CheckRegistry = FakeRegistry; shield.ScanEngine = FakeEngine
shield.load_config = lambda p: config; shield.setup_logger = lambda *a, **k: logger
shield.save_config = lambda c, p: saved.append(json.loads(json.dumps(c)))
shield.History = lambda p: History(os.path.join(tmp, "h.csv"))
started = []
os.startfile = lambda p: started.append(str(p))

# ---- helpers
def walk(w):
    yield w
    for c in w.winfo_children(): yield from walk(c)
def find(root, pred): return [w for w in walk(root) if pred(w)]
def ev(x=5, y=5, **kw): return types.SimpleNamespace(x=x, y=y, **kw)
def fire(w, seq, **kw):
    if w._destroyed: return            # real Tk delivers no events to a destroyed widget
    fn = w.bindings.get(seq)
    assert fn is not None, f"{type(w).__name__} has no binding {seq}"
    fn(ev(**kw))
def click(w):
    fire(w, "<Enter>"); fire(w, "<ButtonPress-1>"); fire(w, "<ButtonRelease-1>"); fire(w, "<Leave>")
def rb(root, text): 
    hits = [w for w in walk(root) if isinstance(w, shield.RoundButton) and w.cget("text").startswith(text)]
    assert hits, f"no RoundButton {text!r}"; return hits
def labels(root): return [w.cget("text") for w in walk(root) if w.winfo_class() == "Label"]

# ---- 1 construction (the real __init__)
app = None
@check("start-up: real __init__ builds header, tabs, status bar and starts the engine")
def _():
    global app
    app = shield.EverydayAIShieldApp()
    assert app.root.titled == "EverydayAI-Shield — AI Security Monitor Tool", app.root.titled
    assert app.root.proto[0] == "WM_DELETE_WINDOW" and app.root.report_callback_exception == app._log_gui_error
    assert app.tray.started and app.engine.runs == 1 and "INFO: EverydayAI-Shield started" in cap.lines
assert app is not None, FAILS
root = app.root

@check("header: logo or text shield, 'AI Security Monitor Tool', Scan Now + status badge same height and row")
def _():
    texts = labels(root)
    assert "AI Security Monitor Tool" in texts and any("EverydayAI-Shield" in t for t in texts)
    scan = rb(root, "▶ Scan Now")[0]; badge = app.status_badge
    assert scan.master is badge.master
    assert tk.Canvas.cget(scan, "height") == tk.Canvas.cget(badge, "height")
    order = badge.master.pack_slaves(); assert order.index(badge) < order.index(scan)   # pack side=right: badge added first = right-most

@check("header: Ack-All is the right-most control, right of the status badge, same height, 8px gaps; no toolbar strip under the tabs")
def _():
    ack, badge = app.ack_all_btn, app.status_badge
    scan = rb(root, "▶ Scan Now")[0]
    assert ack.master is badge.master is scan.master
    order = ack.master.pack_slaves()
    assert order == [ack, badge, scan]                      # pack side=right: first packed = right-most
    assert tk.Canvas.cget(ack, "height") == tk.Canvas.cget(badge, "height") == tk.Canvas.cget(scan, "height")
    assert ack.pack_info()["side"] == "right" and str(badge.pack_info()["padx"]) in ("8", "(8, 8)", "8 8")
    assert "Acknowledge All" not in labels(root) and ack.cget("text").startswith("Ack-All")
    # the alert list starts right under the tab row: the first thing in the Dashboard page is the scrolling canvas
    first = app.dash_frame.pack_slaves()[0]
    assert first.winfo_class() == "Canvas" and not [w for w in app.dash_frame.pack_slaves() if w.winfo_class() == "Frame"]

@check("scan result: status badge, last scan, status bar, tray follow the scan")
def _():
    from gui_theme import badge_colors
    f, b, t = badge_colors("FAIL")
    assert (app.status_badge.cget("text"), app.status_badge.cget("bg"), app.status_badge.cget("border"), app.status_badge.cget("fg")) == ("FAIL", f, b, t)
    assert app.tab_bar.right_text == "Last scan: 2026-12-22 15:55:00"
    t = [i for i in app.tab_bar.find_all() if app.tab_bar.type(i) == "text" and app.tab_bar.itemcget(i, "text").startswith("Last scan")]
    assert len(t) == 1 and app.tab_bar.itemcget(t[0], "anchor") == "e"
    assert "11 checks" in app.status_bar_lbl.cget("text") and app.tray.updates[-1][0] == "FAIL"

@check("alert rows: one per check, worst first, full width, divider between, no stripe")
def _():
    kids = app.cards_frame.pack_slaves()
    assert len(kids) == 22 and len(app.check_cards) == 11
    order = [list(app.check_cards)[0]]
    first_texts = [labels(c)[0] for c in kids[0::2]]
    assert first_texts[0].startswith("Claude Code Permissions") or "Claude Code Permissions" in labels(kids[0])
    for row in kids[0::2]:
        p = row.pack_info(); assert p["padx"] == 0 and p["pady"] == 0 and p["fill"] == "x" and len(row.winfo_children()) == 1
    for line in kids[1::2]: assert line.cget("height") == 1
    names = [w.cget("text") for r in kids[0::2] for w in walk(r) if w.winfo_class() == "Label" and w.cget("text").replace(" ", "").isalpha() and w.cget("font") == shield.FONT_ROW]
    assert names[:4] == ["Claude Code Permissions", "Nmap Health", "Mcp Injection Exposure", "Browser Extension Audit"], names

@check("badges in rows: tinted per status, unknown status falls back to grey")
def _():
    from gui_theme import badge_colors
    rows = app.cards_frame.pack_slaves()[0::2]
    got = []
    for r in rows:
        badge = [w for w in walk(r) if isinstance(w, shield.RoundBadge)][0]
        got.append((badge.cget("text"), badge.cget("bg"), badge.cget("border")))
    assert got[0][:1] == ("FAIL",) and got[0][1:] == badge_colors("FAIL")[:2]
    assert got[-1] == ("WEIRD", badge_colors("UNKNOWN")[0], badge_colors("UNKNOWN")[1]), got[-1]

@check("tabs: clicking each tab shows exactly that page; keys Left/Right; hover")
def _():
    bar = app.tab_bar
    for name in ["Live Log", "Configure", "+ Add Check", "Dashboard"]:
        x0, x1 = bar._tab_spans[bar._tab_names.index(name)]
        fire(bar, "<Motion>", x=(x0 + x1) // 2); fire(bar, "<ButtonPress-1>", x=(x0 + x1) // 2)
        assert app._active_tab == name and bar.selected == name
        shown = [n for n, f in app.tab_frames.items() if f.winfo_manager() == "pack"]
        assert shown == [name], shown
    fire(bar, "<Right>"); assert app._active_tab == "Live Log"
    fire(bar, "<Left>"); assert app._active_tab == "Dashboard"
    fire(bar, "<Leave>"); fire(bar, "<Configure>", width=1000)

@check("Show details: opens and closes the detail area; link text switches")
def _():
    card = app.check_cards["claude_code_permissions"]
    btn = [w for w in walk(card) if w.winfo_class() == "Button"][0]
    assert btn.cget("text") == "▼ Show details"
    detail = [w for w in walk(card) if w.winfo_class() == "Frame" and w.cget("bg") == shield.COLORS["bg_detail"]][0]
    btn.invoke(); assert btn.cget("text") == "▲ Hide details" and detail.winfo_manager() == "pack"
    assert any("Remediation" in t for t in labels(detail)) and any("Administrator" in t for t in labels(detail))
    btn.invoke(); assert btn.cget("text") == "▼ Show details" and detail.winfo_manager() == ""
    assert not [w for w in walk(app.check_cards["ollama_exposure"]) if w.winfo_class() == "Button"]     # no details -> no link

@check("Scan Now: click runs a scan and redraws; keyboard Space/Return also works; disabled does nothing")
def _():
    scan = rb(root, "▶ Scan Now")[0]; n = app.engine.runs
    click(scan); assert app.engine.runs == n + 1
    scan.focused = False; fire(scan, "<FocusIn>"); fire(scan, "<space>"); fire(scan, "<Return>"); fire(scan, "<FocusOut>")
    assert app.engine.runs == n + 3
    scan.configure(state="disabled"); click(scan); assert app.engine.runs == n + 3
    scan.configure(state="normal")

@check("Reviewed: shown for an open FAIL finding; click marks it reviewed in the history and redraws")
def _():
    card = app.check_cards["claude_code_permissions"]
    btn = rb(card, "Reviewed")[0]
    assert app.engine.history.unreviewed("claude_code_permissions")
    click(btn)
    assert not app.engine.history.unreviewed("claude_code_permissions")
    assert not [w for w in walk(app.check_cards["claude_code_permissions"]) if isinstance(w, shield.RoundButton)]
    assert "INFO: Findings history reviewed: claude_code_permissions" in cap.lines

@check("Reviewed: a new WARN-RISK (accepted risk) also gets its Reviewed button, and Ack-All counts it the same way")
def _():
    cid = "mcp_injection_exposure"
    card = app.check_cards[cid]
    assert app.engine.history.unreviewed(cid), "a WARN-RISK that has just appeared must be in the history as unreviewed"
    btn = rb(card, "Reviewed")[0]
    from ack_all import plan
    assert plan(app.engine.last_results, app.engine.registry._checks, app.engine.history)[cid] == {"ack": False, "findings": 1}
    # the header counter equals the number of WARN / WARN-RISK cards that show a Reviewed or Acknowledge button
    cards = [c for c, r in ((r.check_id, r) for r in app.engine.last_results) if r.status in ("WARN", "WARN-RISK")
             and [w for w in walk(app.check_cards[c]) if isinstance(w, shield.RoundButton) and w.cget("text") in ("Reviewed", "Acknowledge")]]
    assert app.ack_all_btn.cget("text") == f"Ack-All ({len(cards)})", (app.ack_all_btn.cget("text"), cards)
    click(btn)
    assert not app.engine.history.unreviewed(cid)
    assert not [w for w in walk(app.check_cards[cid]) if isinstance(w, shield.RoundButton) and w.cget("text") == "Reviewed"]
    assert "INFO: Findings history reviewed: " + cid in cap.lines

@check("per-card Acknowledge (waiting check): click calls acknowledge(), marks history, rescans")
def _():
    mod = app.engine.registry._checks["claude_desktop_update"]; n = app.engine.runs
    btn = rb(app.check_cards["claude_desktop_update"], "Acknowledge")[0]
    click(btn)
    assert mod.calls == 1 and app.engine.runs == n + 1 and "INFO: Acknowledged claude_desktop_update: Claude 1 -> 2 acknowledged" in cap.lines

@check("Acknowledge All: counts waiting WARN, asks, clears, FAIL stays open, button goes back to greyed")
def _():
    # new unreviewed WARN findings (history rows exist from the scans, the earlier buttons cleared two checks)
    app.engine.history.record([R("late_warn", "WARN", "LOW", "new warn", ["x"])]); app.engine.last_results = app.engine.results + [R("late_warn", "WARN", "LOW", "new warn", ["x"])]
    app._render_cards(app.engine.last_results)
    b = app.ack_all_btn
    assert b.cget("state") == "normal" and b.cget("text").startswith("Ack-All (")
    assert b.cget("bg") == "#eab308"
    before = [m for m in messagebox.log if m[0] == "askyesno"]
    click(b)
    assert len([m for m in messagebox.log if m[0] == "askyesno"]) == len(before) + 1
    assert "late_warn" not in {r["check_id"] for r in app.engine.history.unreviewed() if r["status"] == "WARN"}
    assert any("Acknowledge all warnings" in l for l in cap.lines)

@check("Acknowledge All when nothing waits: greyed, click ignored, no dialog")
def _():
    app.engine.results = [r for r in app.engine.results if r.status != "WARN"]
    app.engine.run_now()
    b = app.ack_all_btn; assert b.cget("state") == "disabled" and b.cget("text") == "Ack-All"
    from gui_theme import ACK_ALL
    off = ACK_ALL["disabled"]
    polys = [i for i in b.find_all() if b.type(i) == "polygon"]
    assert [b.itemcget(i, "fill") for i in polys] == [off["edge"], off["highlight"], off["face"]], "greyed Ack-All must still be raised"
    n = len(messagebox.log); click(b); assert len(messagebox.log) == n

@check("scrolling: wheel and keys act on the Dashboard only while the list overflows")
def _():
    from tkinter import Misc
    canvas = [w for w in walk(app.dash_frame) if w.winfo_class() == "Canvas" and not isinstance(w, shield.RoundButton) and not isinstance(w, shield.RoundBadge)][0]
    canvas._view = (0.0, 1.0); canvas.scrolled = []
    fake_full.ALL_BINDINGS["<MouseWheel>"](ev(delta=-120)); assert canvas.scrolled == []          # everything fits: nothing to scroll
    canvas._view = (0.0, 0.5)
    fake_full.ALL_BINDINGS["<MouseWheel>"](ev(delta=-120)); fake_full.ALL_BINDINGS["<MouseWheel>"](ev(delta=120))
    fake_full.ALL_BINDINGS["<Next>"](ev()); fake_full.ALL_BINDINGS["<Up>"](ev())
    assert canvas.scrolled == [(1, "units"), (-1, "units"), (1, "pages"), (-1, "units")], canvas.scrolled
    fake_full.ALL_BINDINGS["<End>"](ev()); assert canvas.moved == 1.0
    app._select_tab("Configure"); canvas.scrolled = []
    fake_full.ALL_BINDINGS["<MouseWheel>"](ev(delta=-120)); fake_full.ALL_BINDINGS["<Down>"](ev()); assert canvas.scrolled == []
    app._select_tab("Dashboard")

@check("scrolling: on the Configure tab the same wheel and keys scroll the Configure list, not the Dashboard's, and not out of the interval box")
def _():
    dash = [w for w in walk(app.dash_frame) if w.winfo_class() == "Canvas" and not isinstance(w, shield.RoundButton) and not isinstance(w, shield.RoundBadge)][0]
    conf = [w for w in walk(app.cfg_frame) if w.winfo_class() == "Canvas" and not isinstance(w, shield.RoundButton)][0]
    spin = [w for w in walk(app.cfg_frame) if w.winfo_class() == "Spinbox"][0]
    app._select_tab("Configure")
    dash._view = (0.0, 0.5); conf._view = (0.0, 1.0); dash.scrolled = []; conf.scrolled = []
    fake_full.ALL_BINDINGS["<MouseWheel>"](ev(delta=-120)); assert conf.scrolled == [] and dash.scrolled == []         # fits: nothing moves
    conf._view = (0.0, 0.5)
    fake_full.ALL_BINDINGS["<MouseWheel>"](ev(delta=-120)); fake_full.ALL_BINDINGS["<Next>"](ev())
    assert conf.scrolled == [(1, "units"), (1, "pages")] and dash.scrolled == [], (conf.scrolled, dash.scrolled)
    conf.scrolled = []; fake_full.ALL_BINDINGS["<Down>"](ev(widget=spin)); assert conf.scrolled == []                  # the box keeps its own Up/Down
    fake_full.ALL_BINDINGS["<Down>"](ev(widget=conf)); assert conf.scrolled == [(1, "units")]
    app._select_tab("Dashboard")

@check("Configure tab: header line holds title, scan interval and Save & Apply; the grid keeps Enabled in the last column")
def _():
    kids = app.cfg_frame.pack_slaves()
    head = kids[0]
    texts = [w.cget("text") for w in head.pack_slaves() if w.winfo_class() == "Label"]
    assert "Check Configuration" in texts and "Scan interval (seconds):" in texts, texts
    assert any(isinstance(w, shield.RoundButton) for w in head.pack_slaves()) and any(w.winfo_class() == "Spinbox" for w in head.pack_slaves())
    boxes = [w for w in walk(app.cfg_frame) if w.winfo_class() == "Checkbutton"]
    assert boxes and all(b.grid_info()["column"] == 3 and b.master.winfo_manager() == "pack" for b in boxes)
    assert all(b.master._cols[2]["weight"] == 1 for b in boxes)           # the description column takes the spare width
    try:
        shield.tk.Frame(boxes[0].master).pack(); raise AssertionError("mixing pack and grid in one parent must be refused")
    except shield.tk.TclError:
        pass

@check("Configure tab: one row per check, checkbox saves config, spinbox + Save & Apply save interval")
def _():
    app._select_tab("Configure")
    boxes = [w for w in walk(app.cfg_frame) if w.winfo_class() == "Checkbutton"]
    assert len(boxes) == 2
    n = len(saved); boxes[0].invoke()
    assert len(saved) == n + 1 and saved[-1]["checks"]["claude_code_permissions"]["enabled"] is False
    boxes[0].invoke(); assert saved[-1]["checks"]["claude_code_permissions"]["enabled"] is True
    app._interval_var.set(300); click(rb(app.cfg_frame, "Save & Apply")[0])
    assert saved[-1]["scan_interval_seconds"] == 300 and app.engine.interval == 300 and "INFO: Config saved" in cap.lines
    spin = [w for w in walk(app.cfg_frame) if w.winfo_class() == "Spinbox"][0]; n = len(saved); spin.invoke(); assert len(saved) == n + 1
    app._select_tab("Dashboard")

@check("About: opens from the status bar, F1 and the tray call; one box only; shows name, version, source version, author; Copy and Close and Escape work")
def _():
    import version
    link = [w for w in walk(app.root) if w.winfo_class() == "Label" and w.cget("text").startswith("About")][0]
    assert link.cget("cursor") == "hand2" and link.pack_info()["side"] == "right"
    fire(link, "<Button-1>")
    boxes = [w for w in app.root.winfo_children() if w.winfo_class() == "Toplevel"]
    assert len(boxes) == 1 and boxes[0].titled == "About " + version.APP_NAME and boxes[0].resizable_xy == (False, False)
    shown = labels(boxes[0])
    for needed in (version.APP_NAME, version.__version__, version.AUTHOR, "Source version", "Author", "Version", "Product"):
        assert any(needed in t for t in shown), (needed, shown)
    src = [t for t in shown if "(" in t and ")" in t and ("main" in t or "detached" in t or "not available" in t)]
    assert src, shown                                                              # the source version row says a commit or "not available"
    fire(link, "<Button-1>"); app.root.bindings["<F1>"](ev())
    assert len([w for w in app.root.winfo_children() if w.winfo_class() == "Toplevel"]) == 1      # still one box
    note = [w for w in walk(boxes[0]) if w.winfo_class() == "Label" and w.cget("text") == ""][0]
    app.root.clipboard = []; app.root.clipboard_clear = lambda: app.root.clipboard.clear(); app.root.clipboard_append = lambda t: app.root.clipboard.append(t)
    click(rb(boxes[0], "Copy details")[0])
    assert note.cget("text").startswith("Copied") and "Author: " + version.AUTHOR in app.root.clipboard[0] and "Version: " + version.__version__ in app.root.clipboard[0]
    click(rb(boxes[0], "Close")[0]); assert boxes[0]._destroyed
    app.show_about(); boxes = [w for w in app.root.winfo_children() if w.winfo_class() == "Toplevel"]
    assert len(boxes) == 1 and not boxes[0]._destroyed                              # the tray route opens it again
    fire(boxes[0], "<Escape>"); assert boxes[0]._destroyed

@check("Live Log tab: log lines appear, colour tags exist, Clear empties, Open Log File opens or says none")
def _():
    app._select_tab("Live Log")
    logger.warning("hello from the test"); assert "hello from the test" in app.log_box.content and set(app.log_box.tags) >= {"INFO", "WARNING", "ERROR", "CRITICAL", "DEBUG"}
    assert app.log_box.opts["state"] == "disabled"
    click(rb(app.log_frame, "Clear")[0]); assert app.log_box.content == ""
    started.clear(); logs = shield.LOG_DIR; had = logs.exists()
    click(rb(app.log_frame, "Open Log File")[0])
    assert started or any(m[0] == "showinfo" and "No log file" in m[1][1] for m in messagebox.log)
    app._select_tab("Dashboard")

@check("Add Check tab: template shown, Open checks/ Folder and Reload All Checks work")
def _():
    app._select_tab("+ Add Check")
    box = [w for w in walk(app.add_frame) if w.winfo_class() == "Text"][0]; assert "def run(config: dict) -> CheckResult" in box.content
    started.clear(); click(rb(app.add_frame, "Open checks/")[0]); assert started == [str(shield.CHECKS_DIR)]
    n = app.registry.reloaded; click(rb(app.add_frame, "↺")[0]); assert app.registry.reloaded == n + 1
    assert any(m[0] == "showinfo" and m[1][0] == "Reloaded" for m in messagebox.log)
    app._select_tab("Dashboard")

@check("window: close hides to tray (or quits without tray), tray 'open' shows it again, quit stops the engine")
def _():
    shield.TRAY_AVAILABLE = True; app._hide_window(); assert root.withdrawn
    app.show_window(); assert not root.withdrawn
    shield.TRAY_AVAILABLE = False; app.tray.icon = None
    app._hide_window(); assert app.engine.stopped and root._destroyed

@check("redraw is stable: repeated renders do not leak widgets")
def _():
    root2 = shield.EverydayAIShieldApp(); n0 = len(list(walk(root2.cards_frame)))
    for _ in range(4): root2._render_cards(root2.engine.last_results)
    assert len(list(walk(root2.cards_frame))) == n0

@check("logo image path: header uses the icon image when it loads")
def _():
    shield.header_logo = lambda size: object()
    a3 = shield.EverydayAIShieldApp()
    assert any(w.winfo_class() == "Label" and "image" in w.opts for w in walk(a3.root))

print(f"PASSED {len(RESULTS)}:"); [print("  ok  ", r) for r in RESULTS]
print(f"FAILED {len(FAILS)}:"); [print("  FAIL", n, "->", m, *t, sep="\n        ") for n, m, t in FAILS]
sys.exit(1 if FAILS else 0)
