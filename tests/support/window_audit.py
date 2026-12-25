"""Window audit: builds the real EverydayAI-Shield window on a strict stand-in for Tk (no display) and fires every control:
Scan Now, tabs, Show details, Reviewed, Acknowledge, Acknowledge All, scrolling, Configure, Live Log, window close.
It checks options, wiring and logic, not how things look. Run: python tests/support/window_audit.py (exit code 1 on any failure)."""
import sys, types, logging, tempfile, os, importlib.util, traceback, json
from pathlib import Path
HERE = Path(__file__).resolve().parent
PROJECT = str(HERE.parents[1])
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
shield.LAST_STATE = Path(tmp) / "last_results.json"          # never the owner's own file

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
    def refresh_menu(self): pass
class FakeRegistry:
    def __init__(self, *a): self._checks = {"claude_desktop_update": Waiting()}; self.check_ids = list(self._checks); self.reloaded = 0
    def reload(self): self.reloaded += 1
class FakeEngine:
    def __init__(self, registry, config, logger):
        self.registry, self.config, self.history, self.callbacks = registry, config, None, []
        self.interval, self.last_results, self.last_scan_time, self.overall_status = 60, [], None, "UNKNOWN"
        self.runs, self.stopped, self.results = 0, False, scenario()
    def add_callback(self, cb): self.callbacks.append(cb)
    def add_progress(self, cb): self.progress = cb
    def start(self): pass
    def stop(self): self.stopped = True
    def run_now(self, changed=False):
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
config = {"scan_interval_seconds": 180, "log_retention_days": 30, "dashboard_view": {"collapsed": []},   # every group open, so the row tests below see every card
          "checks": {"claude_code_permissions": {"enabled": True, "severity": "HIGH", "description": "perms"},
                     "claude_desktop_update": {"enabled": True, "severity": "MEDIUM", "description": "update"},
                     "env_secrets_exposure": {"enabled": True, "severity": "CRITICAL", "description": "API keys in the environment"},
                     "clipboard_exfil": {"enabled": False, "severity": "MEDIUM", "description": "sensitive text on the clipboard"},
                     "network_beaconing": {"enabled": True, "severity": "LOW", "description": "regular outbound calls"}}}
RealTray = shield.TrayIcon; shield.TrayIcon = FakeTray; shield.CheckRegistry = FakeRegistry; shield.ScanEngine = FakeEngine
shield.load_config = lambda p: config; shield.setup_logger = lambda *a, **k: logger
shield.save_config = lambda c, p: saved.append(json.loads(json.dumps(c)))
shield.History = lambda p: History(os.path.join(tmp, "h.csv"))
shield.CONFIG_PATH = Path(tmp) / "config.json"      # the Dashboard view saves its folded groups next to this path: never the real one
started = []
os.startfile = lambda p: started.append(str(p))
import approvals
approvals.default_folder = lambda env=None: Path(tmp) / "approvals"      # never the owner's real log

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
    assert app.tray.started and app.engine.runs == 1 and any(x.startswith("INFO: The window is ready.") for x in cap.lines) and any(x.startswith("INFO: Start: ") for x in cap.lines)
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
    # the Dashboard page: one slim view bar (status filter + count summary), a 1px line, then the scrolling alert list
    slaves = app.dash_frame.pack_slaves()
    bar, line = slaves[0], slaves[1]
    assert bar.winfo_class() == "Frame" and bar.pack_info()["side"] == "top" and bar.pack_info()["fill"] == "x"
    assert app._dash_dropdown.master is bar and app.dash_summary.master is bar
    assert line.winfo_class() == "Frame" and line.cget("height") == 1
    assert slaves.index(app._dash_canvas) > 1 and [w for w in slaves if w.winfo_class() == "Frame"] == [bar, line]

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
    cards = list(app.check_cards.values())
    assert len(app.check_cards) == 11 and len(kids) == 2 * 7 + 2 * 11          # 7 status groups (header + line) and 11 rows (row + line)
    rows = [k for k in kids if k in cards]
    assert [k for k in kids if k in cards] == cards                              # drawn in the order they were registered
    for row in rows:
        p = row.pack_info(); assert p["padx"] == 0 and p["pady"] == 0 and p["fill"] == "x" and len(row.winfo_children()) == 1
        assert kids[kids.index(row) + 1].cget("height") == 1                     # a 1px line under every row
    names = [w.cget("text") for r in rows for w in walk(r) if w.winfo_class() == "Label" and w.cget("text").replace(" ", "").isalpha() and w.cget("font") == shield.FONT_ROW]
    assert names[:4] == ["Claude Code Permissions", "Nmap Health", "Mcp Injection Exposure", "Browser Extension Audit"], names

@check("badges in rows: tinted per status, unknown status falls back to grey")
def _():
    from gui_theme import badge_colors
    rows = list(app.check_cards.values())
    got = []
    for r in rows:
        badge = [w for w in walk(r) if isinstance(w, shield.RoundBadge)][0]
        got.append((badge.cget("text"), badge.cget("bg"), badge.cget("border")))
    assert got[0][:1] == ("FAIL",) and got[0][1:] == badge_colors("FAIL")[:2]
    assert got[-1] == ("WEIRD", badge_colors("UNKNOWN")[0], badge_colors("UNKNOWN")[1]), got[-1]

# ---- Dashboard view: groups by status, status filter, folded groups (dashboard_view.py)
import dashboard_view as dview
def headers():
    """(status, arrow, count text) of every group header now drawn, in order."""
    out = []
    for k in app.cards_frame.pack_slaves():
        if k in app.check_cards.values() or k.winfo_class() != "Frame" or k.cget("height") == 1: continue
        badge = [w for w in k.winfo_children() if isinstance(w, (shield.RoundBadge, shield.RoundButton))]
        if badge:
            lab = [w.cget("text") for w in k.winfo_children() if w.winfo_class() == "Label"]
            out.append((badge[0].cget("text"), lab[0], lab[1], k))
    return out
def reset_view(collapsed=()):
    app._dash_collapsed = list(collapsed); app._dash_filter.set("Show All"); app._dash_filter_last = "Show All"
    app._render_cards(app.engine.last_results)
local_file = Path(tmp) / "config.local.json"

@check("Dashboard view: one header per status group, worst first, with the count; the filter starts on Show All")
def _():
    reset_view()
    assert [(s, a, c) for s, a, c, _ in headers()] == [("FAIL", "▾", "1 check"), ("ERROR", "▾", "1 check"), ("WARN-RISK", "▾", "1 check"), ("WARN", "▾", "2 checks"),
                                                       ("PASS", "▾", "4 checks"), ("SKIP", "▾", "1 check"), ("WEIRD", "▾", "1 check")]
    assert app._dash_filter.get() == "Show All"
    assert app.dash_summary.cget("text") == "11 checks: 1 FAIL, 1 ERROR, 1 WARN-RISK, 2 WARN, 4 PASS, 1 SKIP, 1 WEIRD"
    for _s, _a, _c, h in headers():
        assert h.cget("bg") == shield.COLORS["bg_toolbar"] and h.pack_info()["fill"] == "x"

@check("Dashboard view: the rows of a group are indented under its header (GROUP_INDENT), the group header is not")
def _():
    reset_view()
    assert shield.GROUP_INDENT == 48
    for card in app.check_cards.values():
        body = card.winfo_children()[0]
        assert body.pack_info()["padx"] in ((48, 0), "48 0", (48, 0.0)) or tuple(body.pack_info()["padx"]) == (48, 0), body.pack_info()["padx"]
        assert card.pack_info()["padx"] == 0                                   # the row background still spans the full width
    for _s, _a, _c, h in headers():
        assert h.pack_info()["padx"] == 0

@check("Dashboard view: inside a group the highest severity comes first")
def _():
    reset_view()
    ids = list(app.check_cards)
    assert ids.index("env_secrets_exposure") < ids.index("mcp_package_integrity") < ids.index("clipboard_exfil") < ids.index("ollama_exposure")   # PASS: CRITICAL, HIGH, then LOW by name

@check("Dashboard view: a folded group keeps its header and count but draws no rows; the arrow points right")
def _():
    reset_view(["PASS", "SKIP"])
    assert [(s, a) for s, a, _c, _h in headers() if s in ("PASS", "SKIP")] == [("PASS", "▸"), ("SKIP", "▸")]
    assert not {"ollama_exposure", "clipboard_exfil", "env_secrets_exposure", "mcp_package_integrity", "startup_items"} & set(app.check_cards)
    assert len(app.check_cards) == 6 and "4 checks" in [c for s, _a, c, _h in headers() if s == "PASS"]
    assert app.dash_summary.cget("text").startswith("11 checks")            # the summary still counts everything
    assert "11 checks" in app.status_bar_lbl.cget("text")

@check("Dashboard view: clicking a header opens or folds the group, keeps the other groups, logs it and saves it beside config.json")
def _():
    reset_view(["PASS", "SKIP"]); local_file.unlink(missing_ok=True); n = len(cap.lines)
    h = [h for s, _a, _c, h in headers() if s == "PASS"][0]
    fire(h, "<Button-1>")
    assert "ollama_exposure" in app.check_cards and app._dash_collapsed == ["SKIP"]
    assert any(l == "INFO: Dashboard view: folded groups ['PASS', 'SKIP'] -> ['SKIP']" for l in cap.lines[n:]), cap.lines[n:]
    assert json.loads(local_file.read_text(encoding="utf-8")) == {"dashboard_view": {"collapsed": ["SKIP"]}}
    assert not (Path(tmp) / "config.json").exists()                           # the tracked file is never written for this
    h = [h for s, _a, _c, h in headers() if s == "PASS"][0]
    fire(h, "<Button-1>")
    assert "ollama_exposure" not in app.check_cards and app._dash_collapsed == ["SKIP", "PASS"]
    assert json.loads(local_file.read_text(encoding="utf-8"))["dashboard_view"]["collapsed"] == ["SKIP", "PASS"]

@check("Dashboard view: the keyboard folds a group too (Enter and Space on the focused header)")
def _():
    reset_view(["PASS"])
    h = [h for s, _a, _c, h in headers() if s == "SKIP"][0]
    assert h.cget("takefocus") == 1
    fire(h, "<Return>"); assert app._dash_collapsed == ["PASS", "SKIP"]
    h = [h for s, _a, _c, h in headers() if s == "SKIP"][0]
    fire(h, "<space>"); assert app._dash_collapsed == ["PASS"]

@check("Dashboard view: the whole header row is clickable (row, arrow, count and the raised status button) with a hand cursor")
def _():
    reset_view(["PASS"])
    _s, _a, _c, h = [x for x in headers() if x[0] == "PASS"][0]
    for w in h.winfo_children():
        if isinstance(w, shield.RoundButton):
            assert w.cget("cursor") == "hand2" and w.bindings.get("<ButtonRelease-1>") is not None
        else:
            assert w.bindings.get("<Button-1>") is not None and w.cget("cursor") == "hand2", type(w).__name__
    assert h.bindings.get("<Button-1>") is not None and h.cget("cursor") == "hand2"

@check("Dashboard view: the status of a clickable group is a raised 3-D button; clicking it folds or opens the group")
def _():
    from gui_theme import badge_colors
    reset_view(["PASS"])
    assert {"browser_extension_audit", "claude_desktop_update"} <= set(app.check_cards)         # WARN starts open
    _s, _a, _c, h = [x for x in headers() if x[0] == "WARN"][0]
    btn = [w for w in h.winfo_children() if isinstance(w, shield.RoundButton)][0]
    assert isinstance(btn, shield.GroupButton) and btn.cget("text") == "WARN"
    fill, border, text = badge_colors("WARN")
    assert (btn.cget("bg"), btn.cget("fg"), btn.cget("border")) == (fill, text, border)       # same colours as the flat badge
    polys = [i for i in btn.find_all() if btn.type(i) == "polygon"]
    assert len(polys) == 3                                                                     # lower edge, light top rim, face
    edge, rim, face = [btn.itemcget(i, "fill") for i in polys]
    assert edge not in (face, rim) and edge == shield.shade(border, 0.6) and rim == shield.shade(border, 1.3) and face == fill
    assert tk.Canvas.cget(btn, "height") == 22 + shield.SHADOW + 2                             # room for the edge, like every raised button
    click(btn)
    assert "WARN" in app._dash_collapsed and not {"browser_extension_audit", "claude_desktop_update"} & set(app.check_cards)    # clicking the button folded WARN
    _s, _a, _c, h = [x for x in headers() if x[0] == "WARN"][0]
    click([w for w in h.winfo_children() if isinstance(w, shield.RoundButton)][0])
    assert "WARN" not in app._dash_collapsed and {"browser_extension_audit", "claude_desktop_update"} <= set(app.check_cards)
    local_file.unlink(missing_ok=True)

@check("Dashboard view: a lone chosen group is a flat badge (nothing to click), and the row badges stay flat")
def _():
    reset_view(); app._dash_menu.invoke(1); app._dash_menu.invoke(0)     # leave a clean state first
    entry = [i for i, e in enumerate(app._dash_menu.entries) if e.get("label") == "WARN (2)"][0]
    app._dash_menu.invoke(entry)
    _s, _a, _c, h = headers()[0]
    assert not [w for w in h.winfo_children() if isinstance(w, shield.RoundButton)]
    for card in app.check_cards.values():
        assert not [w for w in walk(card) if isinstance(w, shield.GroupButton)]
    app._dash_menu.invoke(0); local_file.unlink(missing_ok=True)

@check("Dashboard view: a failing save of the folded groups is logged and does not stop the redraw")
def _():
    reset_view(["PASS"]); local_file.write_text("{broken", encoding="utf-8"); n = len(cap.lines)
    h = [h for s, _a, _c, h in headers() if s == "PASS"][0]
    fire(h, "<Button-1>")
    assert "ollama_exposure" in app.check_cards
    assert any(l.startswith("WARNING: Dashboard view: the folded groups were not saved") for l in cap.lines[n:])
    assert local_file.read_text(encoding="utf-8") == "{broken"                 # an unreadable local file is left as it is
    local_file.unlink()

@check("Dashboard view: the drop-down lists Show All, Needs attention and every status with its count; the chosen one is ticked")
def _():
    reset_view(); m = app._dash_menu
    labels_ = [e.get("label") for e in m.entries if e["type"] != "separator"]
    assert labels_ == ["Show All (11)", "Needs attention (6)", "FAIL (1)", "ERROR (1)", "WARN-RISK (1)", "WARN (2)", "PASS (4)", "SKIP (1)", "WEIRD (1)"], labels_
    assert [e["type"] for e in m.entries].count("separator") == 1 and m.entries[2]["type"] == "separator"
    assert all(e["variable"] is app._dash_filter for e in m.entries if e["type"] == "radiobutton")
    assert app._dash_dropdown.cget("text") == "Show All" and app._dash_dropdown.master.master is app.dash_frame
    app._dash_dropdown.open(); assert m.posted and m.grabs == 1               # a click opens the menu under the drop-down

@check("Dashboard view: choosing one status shows only that group, open, with no fold arrow; the choice is logged and not saved")
def _():
    reset_view(["PASS", "SKIP"]); local_file.unlink(missing_ok=True); n = len(cap.lines)
    entry = [i for i, e in enumerate(app._dash_menu.entries) if e.get("label") == "PASS (4)"][0]
    app._dash_menu.invoke(entry)
    assert app._dash_filter.get() == "PASS" and app._dash_dropdown.cget("text") == "PASS"
    assert [(s, a) for s, a, _c, _h in headers()] == [("PASS", " ")]
    assert set(app.check_cards) == {"ollama_exposure", "clipboard_exfil", "env_secrets_exposure", "mcp_package_integrity"}
    assert [l for l in cap.lines[n:] if "filter" in l] == ["INFO: Dashboard view: filter Show All -> PASS"]
    assert json.loads(local_file.read_text(encoding="utf-8")) == {"dashboard_view": {"filter": "PASS"}}     # the last choice is remembered, beside config.json
    assert app.dash_summary.cget("text").endswith("  |  filter: PASS, 4 shown")                              # and the bar says a filter is active
    assert app._dash_collapsed == ["PASS", "SKIP"] and not (Path(tmp) / "config.json").exists()          # the fold choice is untouched
    h = [x[3] for x in headers()][0]
    assert h.bindings.get("<Button-1>") is None                                  # not foldable while one status is chosen
    app._dash_menu.invoke(0)
    assert app._dash_filter.get() == "Show All" and len(headers()) == 7 and "ollama_exposure" not in app.check_cards
    assert json.loads(local_file.read_text(encoding="utf-8")) == {"dashboard_view": {"filter": "Show All"}}
    assert "filter:" not in app.dash_summary.cget("text")
    local_file.unlink()

@check("Dashboard view: Needs attention leaves out PASS and SKIP; Show All brings them back as folded headers")
def _():
    reset_view(["PASS", "SKIP"])
    app._dash_menu.invoke(1)
    assert [s for s, _a, _c, _h in headers()] == ["FAIL", "ERROR", "WARN-RISK", "WARN", "WEIRD"]
    assert "ollama_exposure" not in app.check_cards and "nmap_health" in app.check_cards
    app._dash_menu.invoke(0)
    assert [s for s, _a, _c, _h in headers()][-3:] == ["PASS", "SKIP", "WEIRD"]

@check("Dashboard view: a status with no checks shows a plain line; so does an empty scan")
def _():
    reset_view()
    app._dash_filter.set("FAIL"); app._render_cards([R("only", "PASS", "LOW", "ok")])
    assert "No checks with status FAIL." in labels(app.cards_frame) and not app.check_cards
    app._dash_filter.set("Needs attention"); app._render_cards([R("only", "PASS", "LOW", "ok")])
    assert "Nothing needs attention." in labels(app.cards_frame)
    app._dash_filter.set("Show All"); app._render_cards([])
    assert "No scan results yet." in labels(app.cards_frame) and app.dash_summary.cget("text") == "No results yet"
    app._dash_menu.entries[0]["label"] == "Show All (0)"
    reset_view()

@check("Dashboard view: a filter whose status is gone falls back to Show All on the next redraw")
def _():
    reset_view()
    app._dash_filter.set("WEIRD"); app._render_cards(app.engine.last_results); assert [s for s, *_ in headers()] == ["WEIRD"]
    app._render_cards([R("only", "PASS", "LOW", "ok")])
    assert app._dash_filter.get() == "Show All" and [s for s, *_ in headers()] == ["PASS"]
    reset_view()

@check("Dashboard view: the filter and folded groups do not change Ack-All, the status badge or the tray")
def _():
    reset_view(["PASS", "SKIP"]); before = (app.status_badge.cget("text"), app.ack_all_btn.cget("text"))
    app._dash_menu.invoke([i for i, e in enumerate(app._dash_menu.entries) if e.get("label") == "PASS (4)"][0])
    assert app.ack_all_btn.cget("text") == before[1] and app.ack_all_btn.cget("text").startswith("Ack-All (")    # the waiting WARN is not on screen, still counted
    assert app.status_badge.cget("text") == before[0]
    reset_view()

@check("Dashboard view: the drop-down keeps one width for every choice, and folding keeps the scroll position")
def _():
    reset_view()
    w = app._dash_dropdown._min_w
    for v in dview.filter_values(dview.group(app.engine.last_results)):
        app._dash_filter.set(v); assert app._dash_dropdown._min_w == w
    reset_view(["PASS"])
    app._dash_canvas._view = (0.25, 0.75); h = [h for s, _a, _c, h in headers() if s == "PASS"][0]
    fire(h, "<Button-1>"); assert app._dash_canvas.moved == 0.25
    reset_view()

@check("tabs: clicking each tab shows exactly that page; keys Left/Right; hover")
def _():
    bar = app.tab_bar
    for name in ["Live Log", "AI Evidence", "Configure", "Dashboard"]:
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
    said = labels(detail)[labels(detail).index("What this card means:") + 1:]                       # the help comes last, and the colour of now is marked
    assert [t.split(":")[0].strip() for t in said] == ["Looks at", "PASS", "WARN", "FAIL"] and [t.endswith("(now)") for t in said] == [False, False, False, True]
    bright = [w for w in walk(detail) if w.winfo_class() == "Label" and w.cget("text").endswith("(now)")]
    assert [w.cget("fg") for w in bright] == [shield.COLORS["text_primary"]]
    btn.invoke(); assert btn.cget("text") == "▼ Show details" and detail.winfo_manager() == ""
    card = app.check_cards["ollama_exposure"]                                                       # nothing found: the link is there for the help
    btn = [w for w in walk(card) if w.winfo_class() == "Button"]; assert [b.cget("text") for b in btn] == ["▼ Show details", "Copy details"]
    btn[0].invoke(); assert "What this card means:" in labels(card) and not any("Remediation" in t for t in labels(card)); btn[0].invoke()
    assert [w.cget("text") for w in walk(app.check_cards["weird_check"]) if w.winfo_class() == "Button"] == ["Copy details"]     # nothing found, no help -> no Show link

@check("Copy details: on every card; puts the full text on the clipboard, says so, and turns back")
def _():
    for card in app.check_cards.values(): assert [w.cget("text") for w in walk(card) if w.winfo_class() == "Button"][-1] == "Copy details"
    btn = [w for w in walk(app.check_cards["claude_code_permissions"]) if w.winfo_class() == "Button"][-1]
    held, later = [], []
    btn.clipboard_clear = held.clear; btn.clipboard_append = held.append; btn.after = lambda ms, f: later.append((ms, f))
    btn.invoke(); btn.invoke()
    assert len(held) == 1 and "running as Administrator" in held[0] and "Run without admin" in held[0] and "Status: FAIL" in held[0]
    assert btn.cget("text") == "Copied" and later[0][0] == 2000
    later[0][1](); assert btn.cget("text") == "Copy details"
    def busy(): raise tk.TclError("busy")
    btn.clipboard_clear = busy; btn.invoke(); assert btn.cget("text") == "Not copied"
    later[-1][1]()

@check("Show details: an open card stays open when a scan redraws the list")
def _():
    show = lambda: [w for w in walk(app.check_cards["claude_code_permissions"]) if w.winfo_class() == "Button"][0]
    show().invoke(); app._render_cards(app.engine.last_results); assert show().cget("text") == "▲ Hide details"
    show().invoke(); app._render_cards(app.engine.last_results); assert show().cget("text") == "▼ Show details"

@check("Long cards: the lines that are not shown are counted, and one click shows them")
def _():
    app._render_card(R("long_check", "WARN", details=[f"line {n}" for n in range(26)]))
    card = app.check_cards.pop("long_check"); more = [w for w in walk(card) if w.winfo_class() == "Button" and w.cget("text").startswith("Show all")]
    assert [m.cget("text") for m in more] == ["Show all (11 more)"] and "  line 14" in labels(card) and "  line 15" not in labels(card)
    more[0].invoke()
    assert [t for t in labels(card) if t.startswith("  line")] == [f"  line {n}" for n in range(26)] and more[0]._destroyed
    app._render_cards(app.engine.last_results)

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
    assert plan(app.engine.last_results, app.engine.registry._checks, app.engine.history)[cid]["findings"] == 1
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
    assert any("Acknowledge all: 1 done, 0 failed" in l or "Acknowledge all: " in l for l in cap.lines)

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
    canvas = app._dash_canvas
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
    dash = app._dash_canvas
    conf = app._cfg_canvas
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
    assert boxes and all(b.grid_info()["column"] == 2 and b.master.winfo_manager() == "pack" for b in boxes)
    assert all(b.master._cols[1]["weight"] == 1 for b in boxes)           # the description column takes the spare width
    try:
        shield.tk.Frame(boxes[0].master).pack(); raise AssertionError("mixing pack and grid in one parent must be refused")
    except shield.tk.TclError:
        pass

@check("Configure tab: one row per check, checkbox saves config, spinbox + Save & Apply save interval")
def _():
    app._select_tab("Configure")
    boxes = [w for w in walk(app.cfg_frame) if w.winfo_class() == "Checkbutton"]
    assert len(boxes) == 5
    box = [b for b in boxes if b.opts["variable"] is app._check_vars["claude_code_permissions"]][0]
    n = len(saved); box.invoke()
    assert len(saved) == n + 1 and saved[-1]["checks"]["claude_code_permissions"]["enabled"] is False
    assert "INFO: setting: claude_code_permissions: on -> off" in cap.lines
    box.invoke(); assert saved[-1]["checks"]["claude_code_permissions"]["enabled"] is True
    app._interval_var.set(300); click(rb(app.cfg_frame, "Save & Apply")[0])
    assert saved[-1]["scan_interval_seconds"] == 300 and app.engine.interval == 300 and any(x.startswith("INFO: setting: scan_interval_seconds: ") and x.endswith(" -> 300") for x in cap.lines)
    spin = [w for w in walk(app.cfg_frame) if w.winfo_class() == "Spinbox"][0]; n = len(saved); spin.invoke(); assert len(saved) == n + 1
    app._select_tab("Dashboard")

# ---- Configure view: checks grouped by severity, Show filter, search (config_view.py)
def cfg_rows(): return [w for w in walk(app._cfg_inner) if w.winfo_class() == "Checkbutton"]
def cfg_names(): return [w.cget("text") for w in walk(app._cfg_inner) if w.winfo_class() == "Label" and w.cget("text") in config["checks"]]
def cfg_headers():
    """(severity, arrow, note, header frame) per group header, in order."""
    out = []
    for f in app._cfg_inner.pack_slaves():
        kids = f.pack_slaves() if f.winfo_class() == "Frame" else []
        badges = [k for k in kids if isinstance(k, (shield.RoundBadge, shield.RoundButton))]
        if badges: out.append((badges[0].cget("text"), kids[0].cget("text"), kids[-1].cget("text"), f))
    return out
def cfg_reset(collapsed=(), filt="Show All", query=""):
    app._cfg_collapsed = list(collapsed); app._cfg_filter.set(filt); app._cfg_filter_last = filt; app._cfg_query.set(""); app._cfg_query.set(query)
    app._render_config_rows(); local_file.unlink(missing_ok=True)
def cfg_pick(label):
    i = [i for i, e in enumerate(app._cfg_menu.entries) if e.get("label", "").startswith(label)][0]; app._cfg_menu.invoke(i)

@check("Configure view: slim bar (Show drop-down, search box, count line) and a 1px line sit between the hint and the list")
def _():
    app._select_tab("Configure"); cfg_reset()
    s = app.cfg_frame.pack_slaves()
    bar, line = s[2], s[3]
    assert s[0].winfo_class() == "Frame" and bar.winfo_class() == "Frame" and bar.pack_info()["fill"] == "x"
    assert line.winfo_class() == "Frame" and line.cget("height") == 1 and s.index(app._cfg_canvas) == 4
    kinds = [type(w).__name__ for w in bar.pack_slaves()]
    assert "Dropdown" in kinds and "Entry" in kinds and app._cfg_summary.master is bar and app._cfg_search.master is bar
    assert app._cfg_summary.cget("text") == "5 checks, 4 enabled"

@check("Configure view: checks are grouped CRITICAL, HIGH, MEDIUM, LOW, sorted by name, with a raised fold button and 'n checks, m enabled'")
def _():
    cfg_reset(); h = cfg_headers()
    assert [(a, b, c) for a, b, c, _f in h] == [("CRITICAL", "▾", "1 check, 1 enabled"), ("HIGH", "▾", "1 check, 1 enabled"),
                                                ("MEDIUM", "▾", "2 checks, 1 enabled"), ("LOW", "▾", "1 check, 1 enabled")]
    assert all(isinstance(k, shield.GroupButton) for f in (x[3] for x in h) for k in f.pack_slaves() if isinstance(k, shield.RoundButton))
    assert cfg_names() == ["env_secrets_exposure", "claude_code_permissions", "claude_desktop_update", "clipboard_exfil", "network_beaconing"]
    row = cfg_rows()[0].master
    assert row.winfo_manager() == "pack" and str(row.pack_info()["padx"]) in (f"({shield.GROUP_INDENT}, 12)", f"{shield.GROUP_INDENT} 12")

@check("Configure view: a disabled check has a greyed name; clicking a switch saves, updates the counts and the menu, and keeps the row")
def _():
    cfg_reset()
    names = {w.cget("text"): w for w in walk(app._cfg_inner) if w.winfo_class() == "Label" and w.cget("text") in config["checks"]}
    assert names["clipboard_exfil"].cget("fg") == shield.COLORS["text_muted"] and names["network_beaconing"].cget("fg") == "#fff"
    box = [b for b in cfg_rows() if b.opts["variable"] is app._check_vars["network_beaconing"]][0]
    n = len(saved); box.invoke()
    assert len(saved) == n + 1 and saved[-1]["checks"]["network_beaconing"]["enabled"] is False
    assert names["network_beaconing"].cget("fg") == shield.COLORS["text_muted"]
    assert app._cfg_summary.cget("text") == "5 checks, 3 enabled" and len(cfg_rows()) == 5
    assert [h[2] for h in cfg_headers()][-1] == "1 check, 0 enabled"
    labels_ = [e.get("label") for e in app._cfg_menu.entries]
    assert "Enabled (3)" in labels_ and "Disabled (2)" in labels_
    box.invoke(); assert app._cfg_summary.cget("text") == "5 checks, 4 enabled"

@check("Configure view: clicking a header folds or opens the group, keeps the others, logs it and saves it in config.local.json only")
def _():
    cfg_reset(); n = len(cap.lines)
    head = cfg_headers()[1][3]; fire(head, "<Button-1>")
    assert app._cfg_collapsed == ["HIGH"] and "claude_code_permissions" not in cfg_names() and len(cfg_rows()) == 4
    assert cfg_headers()[1][1] == "▸" and cfg_headers()[0][1] == "▾"
    assert [l for l in cap.lines[n:] if "folded" in l] == ["INFO: Configure view: folded groups [] -> ['HIGH']"]
    assert json.loads(local_file.read_text(encoding="utf-8")) == {"config_view": {"collapsed": ["HIGH"]}}
    assert not (Path(tmp) / "config.json").exists()
    fire(cfg_headers()[2][3], "<Return>"); assert app._cfg_collapsed == ["HIGH", "MEDIUM"]
    assert json.loads(local_file.read_text(encoding="utf-8"))["config_view"]["collapsed"] == ["HIGH", "MEDIUM"]
    fire(cfg_headers()[1][3], "<space>"); assert app._cfg_collapsed == ["MEDIUM"] and "claude_code_permissions" in cfg_names()
    assert app._cfg_summary.cget("text") == "5 checks, 4 enabled"                  # a folded group still counts
    local_file.unlink()

@check("Configure view: the drop-down lists Show All, Enabled, Disabled, then each severity with its count")
def _():
    cfg_reset(); m = app._cfg_menu
    assert [e.get("label") for e in m.entries if e["type"] != "separator"] == [
        "Show All (5)", "Enabled (4)", "Disabled (1)", "CRITICAL (1)", "HIGH (1)", "MEDIUM (2)", "LOW (1)"]
    assert m.entries[3]["type"] == "separator" and all(e["variable"] is app._cfg_filter for e in m.entries if e["type"] == "radiobutton")

@check("Configure view: Enabled and Disabled filters list the matching checks, are logged and remembered beside config.json")
def _():
    cfg_reset(); n = len(cap.lines)
    cfg_pick("Disabled")
    assert cfg_names() == ["clipboard_exfil"] and [h[0] for h in cfg_headers()] == ["MEDIUM"]
    assert [l for l in cap.lines[n:] if "filter" in l] == ["INFO: Configure view: filter Show All -> Disabled"]
    assert json.loads(local_file.read_text(encoding="utf-8")) == {"config_view": {"filter": "Disabled"}}
    assert app._cfg_summary.cget("text") == "5 checks, 4 enabled  |  showing 1" and cfg_headers()[0][1] == "▾"     # folding still possible
    cfg_pick("Enabled"); assert len(cfg_rows()) == 4 and "clipboard_exfil" not in cfg_names()
    cfg_pick("Show All"); assert len(cfg_rows()) == 5 and "showing" not in app._cfg_summary.cget("text")
    assert json.loads(local_file.read_text(encoding="utf-8")) == {"config_view": {"filter": "Show All"}}
    local_file.unlink()

@check("Configure view: choosing one severity shows only that group, open, with a flat badge; a folded group opens")
def _():
    cfg_reset(["MEDIUM"]); cfg_pick("MEDIUM")
    h = cfg_headers(); assert [(a, b) for a, b, _c, _f in h] == [("MEDIUM", " ")]
    assert not any(isinstance(k, shield.GroupButton) for k in h[0][3].pack_slaves()) and h[0][3].bindings.get("<Button-1>") is None
    assert cfg_names() == ["claude_desktop_update", "clipboard_exfil"] and app._cfg_collapsed == ["MEDIUM"]
    local_file.unlink(missing_ok=True)

@check("Configure view: the search box narrows by name or description, any case, opens folded groups, and says so when nothing matches")
def _():
    cfg_reset(["HIGH"]); app._cfg_query.set("PERMS")
    assert cfg_names() == ["claude_code_permissions"] and cfg_headers()[0][1] == " "
    assert app._cfg_summary.cget("text") == "5 checks, 4 enabled  |  showing 1"
    app._cfg_query.set("clipboard"); assert cfg_names() == ["clipboard_exfil"]
    app._cfg_query.set("zzz"); assert cfg_names() == [] and 'No checks match "zzz".' in labels(app._cfg_inner)
    app._cfg_search.bindings["<Escape>"](ev()); assert app._cfg_query.get() == "" and len(cfg_rows()) == 4 and cfg_headers()[1][1] == "▸"
    assert not local_file.exists()                                                    # the search text is never saved

@check("Configure view: Save & Apply and the interval still save; the view settings are not part of the saved checks")
def _():
    cfg_reset(["LOW"], "Enabled"); app._interval_var.set(240); click(rb(app.cfg_frame, "Save & Apply")[0])
    assert saved[-1]["scan_interval_seconds"] == 240 and set(saved[-1]["checks"]) == set(config["checks"])
    assert all(saved[-1]["checks"][c]["enabled"] == v.get() for c, v in app._check_vars.items())
    app._interval_var.set(300); click(rb(app.cfg_frame, "Save & Apply")[0]); cfg_reset(); app._select_tab("Dashboard")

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
    logger.warning("hello from the test"); assert "hello from the test" not in app.log_box.content       # queued: the window fetches it
    app._show_log_lines(); assert "hello from the test" in app.log_box.content and set(app.log_box.tags) >= {"INFO", "WARNING", "ERROR", "CRITICAL", "DEBUG"}
    assert app.log_box.opts["state"] == "disabled"
    click(rb(app.log_frame, "Clear")[0]); assert app.log_box.content == ""
    started.clear()
    click(rb(app.log_frame, "Open Log File")[0])
    assert started or any(m[0] == "showinfo" and "No log file" in m[1][1] for m in messagebox.log)
    app._select_tab("Dashboard")

@check("Configure tab: Reload All Checks works; there is no Add Check tab")
def _():
    assert list(app.tab_frames) == ["Dashboard", "Live Log", "AI Evidence", "Configure"]
    app._select_tab("Configure")
    n = app.registry.reloaded; click(rb(app.cfg_frame, "↺")[0]); assert app.registry.reloaded == n + 1
    assert any(m[0] == "showinfo" and m[1][0] == "Reloaded" for m in messagebox.log)
    app._select_tab("Dashboard")

@check("AI Evidence tab: reads the approvals when opened; Confirm and Dispute are written down; a no changes nothing; the report runs once at a time")
def _():
    from tkinter import filedialog
    import evidence_view
    tab = app.evidence_tab
    app._select_tab("AI Evidence"); assert tab.summary.cget("text") == "No numbered approvals yet."
    log = approvals.ApprovalLog(); log.give("push it", ["push"], "one project", 1); log.give("send it", ["send"], "one file", 1)
    app._select_tab("AI Evidence")
    assert tab.summary.cget("text").startswith("2 approval(s): 2 to check") and "A-0002" in labels(tab.rows) and any("push it" in t for t in labels(tab.rows))
    click(rb(tab.rows, "I said this")[0]); assert log.rows()[-1]["decision"] == "confirmed" and log.rows()[-1]["id"] == "A-0002"
    assert "A-0002" not in labels(tab.rows) and "INFO: AI Evidence: A-0002 to check -> confirmed" in cap.lines       # answered, so it left "To check"
    names = lambda: [t for t in labels(tab.rows) if t.startswith("A-0")]
    def show(value): tab.filter.set(value); tab._on_filter()
    show("Confirmed"); assert names() == ["A-0002"] and len(rb(tab.rows, "I didn")) == 1 and "INFO: AI Evidence: filter To check -> Confirmed" in cap.lines
    show("Disputed"); assert names() == [] and any("Choose All" in t for t in labels(tab.rows))
    show("All"); assert names() == ["A-0002", "A-0001"] and len(rb(tab.rows, "I said this")) == 1
    day = [w for w in walk(tab.rows) if w.bindings.get("<Return>") and w.winfo_class() == "Frame"]; assert len(day) == 1
    day[0].bindings["<Button-1>"](ev()); assert names() == []
    [w for w in walk(tab.rows) if w.bindings.get("<Return>") and w.winfo_class() == "Frame"][0].bindings["<Return>"](ev()); assert len(names()) == 2
    real, tk_ask = messagebox.askyesno, []
    messagebox.askyesno = lambda *a, **k: tk_ask.append(a) or False
    try: click(rb(tab.rows, "I didn")[1])
    finally: messagebox.askyesno = real
    assert len(tk_ask) == 1 and len(log.rows()) == 3
    click(rb(tab.rows, "I didn")[1]); assert log.rows()[-1]["decision"] == "disputed" and "1 confirmed, 0 signed, 1 disputed" in tab.summary.cget("text")
    import beside
    from own_signature.book import Book
    from own_signature import windows
    from tests.support.signing_stand_in import StandIn
    windows.SHARED = StandIn()
    tab.book = Book(log.folder.parent / "signatures"); tab.book.new_key(); __import__("signed_approvals").sign(log, tab.book, {"A-0002": evidence_view.entries(log.rows(), __import__("datetime").datetime.now().astimezone())[0].digest})
    show("All"); assert "0 confirmed, 1 signed" in tab.summary.cget("text") and tab.sign_btn.cget("text") == "Signatures..." and tab.sign_btn.cget("state") == "normal"
    real_used, real_settle, settled = evidence_view.used, evidence_view.settle, []
    evidence_view.used = lambda: {} if settled else {"A-0002": evidence_view.Use("Self-check: used once. NOT AS WRITTEN: expired.", "expired", ("k",))}
    evidence_view.settle = lambda e: settled.append(e.number)
    try:
        show("To check"); assert names() == ["A-0002"] and "1 to check" in tab.summary.cget("text") and any("NOT AS WRITTEN" in t for t in labels(tab.rows))
        click(rb(tab.rows, "I know about it")[0]); assert settled == ["A-0002"] and names() == [] and "0 to check" in tab.summary.cget("text")
    finally: evidence_view.used, evidence_view.settle = real_used, real_settle
    real_thread = beside.threading.Thread
    tab.book.windows.restart(); tab._asked = False; beside.threading.Thread = lambda target, args, daemon: types.SimpleNamespace(start=target)
    try: show("All"); assert "0 signed" in tab.summary.cget("text") and tab._asked and tab.book.windows.known(tab.book.keys()[-1])          # asked beside the window, and drawn again after that
    finally: beside.threading.Thread = real_thread
    tab.refresh(); assert "1 signed" in tab.summary.cget("text")
    made = []; old = evidence_view.make_report
    evidence_view.make_report = lambda folder: made.append(folder) or evidence_view.Outcome("C:/r.html", ("1. Which? SHOWN",))
    try:
        filedialog.answer = ""; click(rb(app.evidence_frame, "Make report")[0]); assert not made and not tab._busy
        tab._work("C:/p"); assert made == ["C:/p"]
    finally: evidence_view.make_report = old
    import recovery
    made_sheet = recovery.make; recovery.make = lambda: "C:/sheet.html"; started.clear()
    try: click(rb(app.evidence_frame, "Recovery sheet")[0]); assert started == ["C:/sheet.html"]
    finally: recovery.make = made_sheet
    tab._finished(evidence_view.Outcome("C:/r.html", ("1. Which? SHOWN",))); assert "Saved: C:/r.html" in tab.report_note.cget("text")
    started.clear(); click(rb(app.evidence_frame, "Open report")[0]); assert started == ["C:/r.html"]
    app._select_tab("Dashboard")

@check("Sign window: all that waits in one list, the pressed card first; ticks, a no, taking back; one PIN for what is ticked; then a new scan")
def _():
    import beside, sign_window
    from own_signature import windows
    from own_signature.book import Book
    from own_signature.lines import Part
    from tests.support.signing_stand_in import StandIn
    windows.SHARED = pc = StandIn(); waits, done, wrong = {"one": ["a", "b"], "two": ["c"]}, [], []
    home = os.environ.get("USERPROFILE"); os.environ["USERPROFILE"] = __import__("tempfile").mkdtemp()                 # a book without a key
    def made(name, **more):
        def ask(config):
            if wrong: raise OSError("x")
            return [(k, f"{k}: line of {name}\n\nall of {k}") for k in waits[name]]
        def signed(config, keys, line): waits[name][:] = [k for k in waits[name] if k not in keys]; done.append((name, list(keys))); return []
        return types.SimpleNamespace(CHECK_ID=name, ACTION="Sign it...", SIGNS=f"Things of {name}", sign_choices=ask, part=lambda c, keys: Part(name, f"{name} {keys}", {k: "a" * 64 for k in keys}), signed=signed,
                                     waiting=lambda: len(waits[name]), **more)
    two = made("two", refuse=lambda c, k: waits["two"].remove(k) or f"{k}: gone", in_force=lambda c: [("old", "old one\n\nall of old")] if "old" not in done else [], take_back=lambda c, k: done.append(k) or f"{k}: taken back")
    checks, real_thread = app.engine.registry._checks, beside.threading.Thread; before = dict(checks); checks.update(one=made("one", confirms=lambda k: k == "a"), two=two)
    beside.threading.Thread = lambda target, args, daemon: types.SimpleNamespace(start=target)
    text = lambda w: w.text.get("1.0", "end").strip()
    box = lambda w, key: next(r.children[0] for r in walk(w.rows) if r.winfo_class() == "Frame" and r.bindings.get("<space>") and r.children[1].cget("text").startswith(key))
    try:
        app._run_action("two", two); w = app._sign_window; titles = labels(w.rows)
        assert w.place.cget("text") == "3 wait for your signature" and titles.index("Things of two") < titles.index("Things of one") < titles.index(sign_window.IN_FORCE) and text(w) == "c: line of two\n\nall of c"
        app.open_sign_window(); assert app._sign_window is w                                                                       # one window at a time
        assert w.sign_btn.cget("text") == "Sign the 1 ticked..." and box(w, "a").cget("text") == sign_window.ON and box(w, "b").cget("text") == sign_window.OFF
        assert w.no_btn.cget("state") == "normal" and w.back_btn.cget("state") == "disabled"
        assert w.tick_btn.cget("text") == "Tick this line"; click(w.tick_btn); assert (w.tick_btn.cget("text"), w.sign_btn.cget("text"), box(w, "c").cget("text")) == ("Untick this line", "Sign the 2 ticked...", sign_window.ON) and text(w).startswith("c: line")      # the line that is read, without looking for its box
        click(w.tick_btn); assert w.sign_btn.cget("text") == "Sign the 1 ticked..." and w.tick_btn.cget("text") == "Tick this line"
        box(w, "b").bindings["<Button-1>"](ev()); assert text(w).startswith("b: line") and w.sign_btn.cget("text") == "Sign the 2 ticked..." and w.no_btn.cget("state") == "disabled"
        box(w, "a").master.bindings["<space>"](ev()); assert w.sign_btn.cget("text") == "Sign the 1 ticked..."
        box(w, "c").master.bindings["<Return>"](ev()); click(w.no_btn); assert waits["two"] == [] and "c: gone" in w.said.cget("text") and w.sign_btn.cget("text") == "Sign the 1 ticked..."      # what was ticked stays so
        box(w, "old").master.bindings["<Button-1>"](ev()); assert text(w).startswith("old one") and w.back_btn.cget("state") == "normal" and w.tick_btn.cget("state") == "disabled"
        w.tick(); assert w.sign_btn.cget("text") == "Sign the 1 ticked..."                                                              # what counts already cannot be ticked
        click(w.back_btn); assert "old" in done and sign_window.IN_FORCE not in labels(w.rows)
        click(w.sign_btn); assert "no key yet" in w.said.cget("text") and waits["one"] == ["a", "b"]
        Book().new_key(); click(w.sign_btn); assert done[-1] == ("one", ["b"]) and "S-0001" in w.said.cget("text") and w.place.cget("text") == "1 waits for your signature" and pc.asked.count("sign") == 1
        assert w.sign_btn.cget("text") == "Nothing is ticked" and w.sign_btn.cget("state") == "disabled"
        w._wheel(types.SimpleNamespace(widget=w.rows, delta=-120)); w._wheel(types.SimpleNamespace(widget=w.text, delta=-120)); assert w.canvas.scrolled == [(1, "units")]
        wrong.append(1); w.look(); assert "could not be told" in w.said.cget("text") and w.place.cget("text") == "Nothing waits for your signature"
        runs = app.engine.runs; click(rb(w.win, "Close")[0]); assert not w.win.winfo_exists() and app.engine.runs == runs + 1 and any("Sign with one PIN: 1 thing(s): one b" in line for line in cap.lines)
        wrong.clear(); app.open_sign_window(); assert app._sign_window is not w; app._sign_window.win.bindings["<Escape>"](ev()); assert app.engine.runs == runs + 1        # nothing was changed, so nothing is scanned
    finally:
        checks.clear(); checks.update(before); beside.threading.Thread = real_thread; __import__("shutil").rmtree(os.environ.pop("USERPROFILE"), ignore_errors=True)
        if home is not None: os.environ["USERPROFILE"] = home

@check("the button of a check that signs asks only when something waits; else it is quiet and shows what was signed")
def _():
    m = types.SimpleNamespace(ACTION="Sign my tasks...", waiting=lambda: 1); assert shield.action_steps(m) == [("Sign my tasks...", "now")]
    m.waiting = lambda: 0; assert shield.action_steps(m) == [("See what I signed...", "look")]
    m.action = lambda c: ""; assert shield.action_steps(m) == [("Sign my tasks...", "now")]              # its button does something else: always there
    assert shield.action_steps(types.SimpleNamespace(ACTION="Look")) == [("Look", "now")]

@check("a chat asks: within seconds the window for all signatures opens with it on top, once; not when the check is off; the tray says it")
def _():
    import beside
    from ai_evidence import questions
    checks, real_thread, real_after, told, shown = app.engine.registry._checks, beside.threading.Thread, tk.Tk.after, [], []; before = dict(checks)
    q = questions.Questions(); one = lambda scope: q.ask("My chat", ["service"], scope, "why not", 1, 1, "Restart-Service demo")
    checks["command_approvals"] = types.SimpleNamespace(CHECK_ID="command_approvals", SIGNS="What chats ask you for", sign_choices=lambda c: shown.append(1) or [(i, questions.shown(x)) for i, x in q.waiting().items()], part=None, signed=None, waiting=lambda: 0)
    beside.threading.Thread = lambda target, args, daemon: types.SimpleNamespace(start=target)
    later = []; tk.Tk.after = lambda self, ms, f=None, *a: later.append((ms, f)) if ms == shield.QUESTIONS_EVERY_MS else f(*a)
    fake, real_tell = app.tray, RealTray.tell; app.tray = types.SimpleNamespace(icon=types.SimpleNamespace(notify=lambda text, title: told.append(title)), tell=lambda title, text: real_tell(app.tray, title, text))
    try:
        app._look_for_questions(); assert not told and later[-1][0] == 3000
        one("the demo"); later[-1][1](); w = app._sign_window; assert told == ["A chat asks for your yes"] and w.win.winfo_exists() and "Restart-Service demo" in w.text.get("1.0") and w.sign_btn.cget("text") == "Nothing is ticked"      # what allows something is never ticked by itself
        looks = len(shown); later[-1][1](); assert len(told) == 1 and len(shown) == looks                                                 # the same question is not told twice
        one("another"); later[-1][1](); assert app._sign_window is w and len(w.waits) == 2 and len(told) == 2
        w.busy = "PIN"; one("third"); later[-1][1](); assert len(w.waits) == 2; w.busy = ""; w.close()                                      # not while Windows asks for the PIN
        app.config.setdefault("checks", {})["command_approvals"] = {"enabled": False}; one("fourth"); later[-1][1](); assert len(told) == 3
        app.tray.icon = types.SimpleNamespace(notify=lambda *a: 1 / 0); app.tray.tell("a", "b"); app.tray.icon = None; app.tray.tell("a", "b")
    finally:
        checks.clear(); checks.update(before); beside.threading.Thread, tk.Tk.after = real_thread, real_after; app.config["checks"].pop("command_approvals", None); app.tray = fake
        for p in q.root.glob("*.json"): p.unlink()

@check("window: close hides to tray (or quits without tray), tray 'open' shows it again, quit stops the engine")
def _():
    shield.TRAY_AVAILABLE = True; app._hide_window(); assert root.withdrawn
    app.show_window(); assert not root.withdrawn
    shield.TRAY_AVAILABLE = False; app.tray.icon = None
    app._hide_window(); assert app.engine.stopped and root._destroyed

@check("first scan: the window is there before it starts; cards arrive while it runs, without Acknowledge, then the full list")
def _():
    waiting, real = [], tk.Tk.after
    tk.Tk.after = lambda self, ms, f=None, *a: waiting.append((ms, f))
    try:
        a = shield.EverydayAIShieldApp()
        assert a.engine.runs == 0 and list(a.tab_frames) and [t for t in labels(a.cards_frame) if t.startswith("The first scan is running")]
        started_by = [f for ms, f in waiting if ms == shield.FIRST_SCAN_DELAY_MS]; assert len(started_by) == 1
        waiting.clear(); a.engine.progress(scenario()[:4], 11)
        assert waiting and not a.check_cards
        waiting.pop()[1]()
        assert set(a.check_cards) == {"claude_code_permissions", "mcp_injection_exposure", "browser_extension_audit", "claude_desktop_update"}
        assert a.dash_summary.cget("text") == "First scan: 4 of 11 checks done" and a.status_badge.cget("text") == "INITIALIZING"
        assert not [w for w in walk(a.check_cards["claude_desktop_update"]) if isinstance(w, shield.RoundButton) and w.cget("text") == "Acknowledge"]
        assert not [t for t in labels(a.cards_frame) if t.startswith("The first scan")]
        a.engine.progress(scenario()[:5], 11); late = waiting.pop()[1]
        started_by[0](); assert a.engine.runs == 1
        while waiting: waiting.pop(0)[1]()
        assert len(a.check_cards) == 11 and a.status_badge.cget("text") == "FAIL" and [w for w in walk(a.check_cards["claude_desktop_update"]) if isinstance(w, shield.RoundButton) and w.cget("text") == "Acknowledge"]
        late(); assert len(a.check_cards) == 11                      # progress that comes too late changes nothing
    finally: tk.Tk.after = real

@check("a check with something to do by hand: its button is on the card (on a green card under Show details), asks first, works while the window stays free, and scans afterwards")
def _():
    import types as _t
    class Now:
        def __init__(self, target, args=(), daemon=None): self.target = target
        def start(self): self.target()
    module = _t.SimpleNamespace(ACTION="Do it now", ACTION_QUESTION="Sure?", action=lambda c: (True, ["all done"]))
    a = shield.EverydayAIShieldApp()
    real_checks, real_thread, real_info = dict(a.engine.registry._checks), shield.threading.Thread, messagebox.showinfo
    said, shown, runs = [], [], lambda: a.engine.runs
    a.engine.registry._checks["ollama_exposure"] = module
    shield.messagebox.askokcancel, shield.messagebox.showinfo, shield.threading.Thread = lambda *a, **k: True, lambda *a, **k: (said.append(a[1]), shown.append(runs())), Now
    try:
        a._render_cards(scenario())
        def find(): return [w for w in walk(a.cards_frame) if isinstance(w, shield.RoundButton) and w.cget("text") == "Do it now"]
        def area(): return [w for w in walk(a.check_cards["ollama_exposure"]) if w.winfo_class() == "Frame" and w.cget("bg") == shield.COLORS["bg_detail"]][0]
        assert len(find()) == 1 and find()[0] in list(walk(area())) and find()[0].master.cget("bg") == shield.COLORS["bg_detail"]                # green: tucked away
        a._actions["ollama_exposure"] = {}; a._render_cards(scenario())
        assert not find() and [w.cget("text") for w in walk(a.check_cards["ollama_exposure"]) if isinstance(w, shield.RoundButton)] == ["Working. This can take a few minutes"]
        assert not [w for w in walk(area()) if isinstance(w, shield.RoundButton)]; a._actions.clear()                                               # while it works: on the card
        for status in ("WARN", "FAIL", "SKIP", "ERROR"):
            a._render_cards([R("ollama_exposure", status, details=["d"])]); assert len(find()) == 1 and find()[0] not in list(walk(area())), status
        a._render_cards(scenario())
        before = a.engine.runs
        a._run_action("ollama_exposure", module)
        assert said == ["all done"] and shown == [before + 1] and not a._actions                                                                  # scanned before the message, which waits for a click
        asked, did, answers = [], [], [True, False]
        module.action_choices = lambda c: [("one", "Start one?"), ("two", "Start two?")]
        module.action = lambda c, chosen: did.append(chosen) or (False, ["no luck"])
        real_yes, real_warn = shield.messagebox.askyesno, shield.messagebox.showwarning
        shield.messagebox.askyesno, shield.messagebox.showwarning = lambda t, q, **k: asked.append(q) or answers.pop(0), lambda *x, **k: said.append(x[1])
        try:
            a._run_action("ollama_exposure", module); assert asked == ["Start one?", "Start two?"] and did == [["one"]] and said[-1] == "no luck"   # one yes for each
            answers[:] = [False, False]; a._run_action("ollama_exposure", module); assert did == [["one"]]
            module.action_choices = lambda c: []; a._run_action("ollama_exposure", module); assert did == [["one"]] and "nothing here" in said[-1]
        finally: shield.messagebox.askyesno, shield.messagebox.showwarning = real_yes, real_warn
    finally:
        a.engine.registry._checks.clear(); a.engine.registry._checks.update(real_checks)
        shield.threading.Thread, shield.messagebox.showinfo = real_thread, real_info
        a._render_cards(scenario())

@check("start with results of the last scan: they are shown at once, without buttons that need a scan, until the new scan is complete")
def _():
    import last_state
    old = [R("claude_desktop_update", "WARN", "MEDIUM", "from yesterday", ["d"]), R("gone_check", "FAIL")]
    last_state.save(shield.LAST_STATE, old, "2026-12-22 23:00:00")
    waiting, real = [], tk.Tk.after
    tk.Tk.after = lambda self, ms, f=None, *a: waiting.append((ms, f))
    try:
        a = shield.EverydayAIShieldApp()
        assert list(a.check_cards) == ["claude_desktop_update"] and a.status_badge.cget("text") == "WARN" and a.tray.updates[-1][0] == "WARN"
        assert not [w for w in walk(a.check_cards["claude_desktop_update"]) if isinstance(w, shield.RoundButton) and w.cget("text") == "Acknowledge"]
        begin = [f for ms, f in waiting if ms == shield.QUIET_START_MS]; assert len(begin) == 1 and not [1 for ms, f in waiting if ms == shield.FIRST_SCAN_DELAY_MS]
        assert shield.QUIET_START_MS >= 5000 and a.engine.runs == 0
        waiting.clear(); a.engine.progress(scenario()[:4], 11); waiting.pop()[1]()
        assert list(a.check_cards) == ["claude_desktop_update"]                                  # nothing changes before the scan is complete
        a._toggle_group("WARN"); a._toggle_group("WARN"); assert list(a.check_cards) == ["claude_desktop_update"]
        waiting.clear(); begin[0](); assert a.engine.runs == 1
        while waiting: waiting.pop(0)[1]()
        assert len(a.check_cards) == 11 and a.status_badge.cget("text") == "FAIL" and a._old == []
        kept, when = last_state.load(shield.LAST_STATE, CheckResult, {r.check_id for r in scenario()})
        assert len(kept) == 11 and when == a.engine.last_scan_time
    finally:
        tk.Tk.after = real; shield.LAST_STATE.unlink(missing_ok=True)

@check("Dashboard view: a new start comes back with the last filter, and a saved filter that no longer exists falls back to Show All")
def _():
    config["dashboard_view"] = {"collapsed": [], "filter": "WARN"}
    try:
        a = shield.EverydayAIShieldApp()
        assert a._dash_filter.get() == "WARN" and a._dash_dropdown.cget("text") == "WARN"
        assert set(a.check_cards) == {"browser_extension_audit", "claude_desktop_update"}
        assert a.dash_summary.cget("text").endswith("filter: WARN, 2 shown")
        config["dashboard_view"] = {"collapsed": [], "filter": "NO-SUCH-STATUS"}
        b = shield.EverydayAIShieldApp()
        assert b._dash_filter.get() == "Show All" and len(b.check_cards) == 11
        config["dashboard_view"] = {"collapsed": [], "filter": 42}
        c = shield.EverydayAIShieldApp()
        assert c._dash_filter.get() == "Show All"
    finally:
        config["dashboard_view"] = {"collapsed": []}

@check("Configure view: a new start comes back with the last filter and folded groups; a bad saved filter falls back to Show All")
def _():
    config["config_view"] = {"collapsed": ["LOW", 5, "LOW"], "filter": "Disabled"}
    try:
        a = shield.EverydayAIShieldApp()
        assert a._cfg_filter.get() == "Disabled" and a._cfg_collapsed == ["LOW"]
        assert [w.cget("text") for w in walk(a._cfg_inner) if w.winfo_class() == "Label" and w.cget("text") in config["checks"]] == ["clipboard_exfil"]
        config["config_view"] = {"filter": "NOPE", "collapsed": "x"}
        b = shield.EverydayAIShieldApp()
        assert b._cfg_filter.get() == "Show All" and b._cfg_collapsed == [] and len(b._check_vars) == 5
        config["config_view"] = {"filter": 42}
        assert shield.EverydayAIShieldApp()._cfg_filter.get() == "Show All"
    finally:
        config.pop("config_view", None)

@check("redraw is stable: repeated renders do not leak widgets")
def _():
    root2 = shield.EverydayAIShieldApp(); n0 = len(list(walk(root2.cards_frame)))
    for _ in range(4): root2._render_cards(root2.engine.last_results)
    assert len(list(walk(root2.cards_frame))) == n0
    c0 = len(list(walk(root2._cfg_inner)))
    for _ in range(4): root2._render_config_rows()
    assert len(list(walk(root2._cfg_inner))) == c0

@check("logo image path: header uses the icon image when it loads")
def _():
    shield.header_logo = lambda size: object()
    a3 = shield.EverydayAIShieldApp()
    assert any(w.winfo_class() == "Label" and "image" in w.opts for w in walk(a3.root))

print(f"PASSED {len(RESULTS)}:"); [print("  ok  ", r) for r in RESULTS]
print(f"FAILED {len(FAILS)}:"); [print("  FAIL", n, "->", m, *t, sep="\n        ") for n, m, t in FAILS]
sys.exit(1 if FAILS else 0)
