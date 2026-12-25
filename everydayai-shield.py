"""
EverydayAI-Shield - Main Application
System tray icon + Tkinter dashboard GUI
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import start_errors

if __name__ == "__main__":
    start_errors.watch(os.path.dirname(os.path.abspath(__file__)))          # before the imports: one that fails is the likeliest reason

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import threading
import logging
from pathlib import Path
from functools import lru_cache

# ─── Path Setup ───────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).parent
CHECKS_DIR = BASE_DIR / "checks"
LOG_DIR = BASE_DIR / "logs"
CONFIG_PATH = BASE_DIR / "config.json"
LAST_STATE   = BASE_DIR / "history" / "last_results.json"
ICON_DIR = BASE_DIR / "icon_img"
# One icon file (red shield with a white E, cropped so the shield fills the frame) serves the window/taskbar, the header logo
# and the tray. Spares kept in icon_img: EverydayAI-Shield_ori.ico (the earlier red icon, smaller in its frame) and
# EverydayAI-Shield_purple.ico (the half purple, half black design; EverydayAI-Shield.png is its design image).
ICON_ICO = ICON_DIR / "EverydayAI-Shield.ico"

sys.path.insert(0, str(BASE_DIR))
from engine import load_config, save_config, setup_logger, CheckRegistry, ScanEngine, CheckResult
from history import History, summary
import ack_all
import app_log
import version
import restart
import ai_block
import on_demand_setting
import review
import to_sign
from review_window import ReviewWindow
from sign_window import SignWindow
import config_layers
import config_view
import dashboard_view
import about
import build_info
import card_help
from ai_evidence import questions
from evidence_tab import EvidenceTab
import full_speed
import gui_gc
import last_state
import own_files
from gui_log import QueueLogHandler
from gui_widgets import RoundButton, RoundBadge, Dropdown, SHADOW, TabBar, AutoScrollbar, shade
from scroll_router import ScrollRouter
from gui_theme import COLORS, ACK_ALL, SEVERITY, WINDOW, badge_colors, severity_color

# ─── Colors (dark theme) ──────────────────────────────────────────────────────
BG_MAIN = COLORS["bg_row"]          # page and alert rows
BG_SURFACE = COLORS["bg_header"]    # header, tab bar, status bar
BG_ROW = COLORS["bg_row"]
BG_CARD = COLORS["btn_sec_bg"]      # raised surfaces on the Configure tab
BORDER = COLORS["divider"]
ACCENT = COLORS["tab_accent"]
ACCENT2 = "#3de8c8"

STATUS_COLORS = {s: badge_colors(s)[2] for s in ("PASS", "WARN", "WARN-RISK", "FAIL", "ERROR", "SKIP", "UNKNOWN")}   # the text colour of each status badge

TRAY_COLORS = {
    "PASS":    "green",
    "WARN":    STATUS_COLORS["WARN"],
    "WARN-RISK": STATUS_COLORS["WARN-RISK"],
    "FAIL":    "red",
    "UNKNOWN": "gray",
}

FONT_MONO = ("Consolas", 9)
FONT_BODY = ("Segoe UI", 10)
FONT_LABEL = ("Segoe UI", 9)
FONT_TITLE = ("Segoe UI", 12, "bold")
FONT_HEAD  = ("Segoe UI", 10, "bold")
FONT_BTN   = ("Segoe UI", 9, "bold")    # [Scan Now] and the header status badge
FONT_BADGE = ("Segoe UI", 9, "bold")    # status badge in an alert row
FONT_ROW   = ("Segoe UI", 11, "bold")   # check name in an alert row
TAB_NAMES = ["Dashboard", "Live Log", "AI Evidence", "Configure"]
SCROLLBAR_STYLE = "Shield.Vertical.TScrollbar"
HEADER_LOGO_SIZE = 32   # px, icon in front of the tool name
HEADER_CONTROL_H = 26   # px, [Scan Now] and the status badge share this height
LOG_POLL_MS = 200          # how often the Live Log tab fetches new lines
FIRST_SCAN_DELAY_MS = 400  # nothing to show yet: scan as soon as the window is drawn
QUESTIONS_EVERY_MS = 3000            # how often the folder with questions of chats is looked at
QUIET_START_MS = 10000     # the last results are shown: leave the PC alone for a moment, then scan
GROUP_INDENT = 48        # px, how far an alert row is moved right of its status group header
NEUTRAL_BTN = COLORS["btn_sec_bg"]  # face of the quiet buttons (Clear, Open Log File, Reload All Checks)


# ─── Tray Icon (optional, gracefully degrades) ────────────────────────────────
try:
    import pystray
    from PIL import Image, ImageDraw
    TRAY_AVAILABLE = True
except ImportError:
    TRAY_AVAILABLE = False

try:
    from PIL import ImageTk
except ImportError:
    ImageTk = None


@lru_cache(maxsize=8)
def _logo_image(size: int):
    """The program icon at size x size, taken from the smallest .ico frame that is large enough,
    or None if the file is missing or unreadable."""
    try:
        with Image.open(ICON_ICO) as ico:
            frames = sorted(w for w, _ in ico.info.get("sizes", ()))
            if frames:
                side = next((w for w in frames if w >= size), frames[-1])
                ico.size = (side, side)
            img = ico.convert("RGBA")
        return img if img.size == (size, size) else img.resize((size, size), Image.LANCZOS)
    except Exception:
        return None


def header_logo(size: int):
    """The program logo as a Tk image for the header, or None (the header then shows the text shield instead)."""
    if ImageTk is None:
        return None
    img = _logo_image(size)
    if img is None:
        return None
    try:
        return ImageTk.PhotoImage(img)
    except Exception:
        return None


def create_tray_image(color: str, size=64) -> "Image":
    """Tray icon: the program logo with a status dot (color) in the bottom-right corner.
    Falls back to a plain coloured shield if the logo file cannot be loaded."""
    logo = _logo_image(size)
    if logo is not None:
        img = logo.copy()
        draw = ImageDraw.Draw(img)
        r = max(4, int(size * 0.22))
        cx, cy = size - r - 1, size - r - 1
        draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=color,
                     outline=(255, 255, 255, 255), width=max(1, size // 32))
        return img
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    # Shield shape
    margin = 4
    w, h = size - margin * 2, size - margin * 2
    x0, y0 = margin, margin
    # Shield polygon
    pts = [
        (x0 + w//2, y0),           # top center
        (x0 + w, y0 + h//3),       # top right
        (x0 + w, y0 + int(h*0.6)), # mid right
        (x0 + w//2, y0 + h),       # bottom center
        (x0, y0 + int(h*0.6)),     # mid left
        (x0, y0 + h//3),           # top left
    ]
    draw.polygon(pts, fill=color)
    return img


def style_scrollbar(style) -> str:
    """Slim dark scrollbar (no arrow buttons) that fits the form. Returns the style name to use, or the stock one if the
    theme refuses the change. Call after style.theme_use("clam")."""
    try:
        style.layout(SCROLLBAR_STYLE, [("Vertical.Scrollbar.trough", {
            "sticky": "ns", "children": [("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
        thumb = COLORS["scroll_thumb"]
        style.configure(SCROLLBAR_STYLE, background=thumb, troughcolor=BG_MAIN, bordercolor=BG_MAIN, lightcolor=thumb,
                        darkcolor=thumb, relief="flat", borderwidth=0, gripcount=0, arrowsize=10, width=10)
        style.map(SCROLLBAR_STYLE, background=[("pressed", COLORS["scroll_thumb_active"]),
                                               ("active", COLORS["scroll_thumb_active"])])
        return SCROLLBAR_STYLE
    except tk.TclError:
        return "Vertical.TScrollbar"


def wrap_to_width(label) -> None:
    """Re-wrap a label's text to its current width whenever the window is resized."""
    label.bind("<Configure>", lambda e, lbl=label: lbl.configure(wraplength=max(200, e.width - 8)))


def link_button(parent, text, bg):
    """A flat button that looks like a link, for the small actions of a card."""
    return tk.Button(parent, text=text, font=FONT_LABEL, fg=COLORS["text_link"], bg=bg, activeforeground=COLORS["text_link"], activebackground=bg,
                     relief="flat", bd=0, cursor="hand2")


def detail_line(parent, text) -> None:
    label = tk.Label(parent, text=f"  {text}", font=FONT_MONO, fg=COLORS["text_muted"], bg=COLORS["bg_detail"], anchor="w", justify="left", wraplength=820)
    label.pack(fill="x")
    wrap_to_width(label)


def help_lines(parent, rows) -> None:
    """What the card means and what to do, one line per colour. The line for the colour the card has now is brighter."""
    if not rows:
        return
    tk.Label(parent, text=card_help.TITLE, font=FONT_HEAD, fg=ACCENT2, bg=COLORS["bg_detail"]).pack(anchor="w", pady=(6, 0))
    for label, text, now in rows:
        line = tk.Label(parent, text=f"  {label}: {text}" + ("  (now)" if now else ""), font=FONT_LABEL, fg=COLORS["text_primary" if now else "text_muted"],
                        bg=COLORS["bg_detail"], anchor="w", justify="left", wraplength=820)
        line.pack(fill="x")
        wrap_to_width(line)


def elevated() -> str:
    """Does Shield run as administrator? For the first line of the log."""
    try:
        import ctypes
        return "yes" if ctypes.windll.shell32.IsUserAnAdmin() else "no"
    except (AttributeError, OSError):
        return "not known"


COPY_TEXT = "Copy details"
HELP = card_help.load()


def copy_card(button, result) -> None:
    """Put the card's full text on the clipboard; the button says for two seconds whether it worked."""
    try:
        button.clipboard_clear()
        button.clipboard_append(dashboard_view.card_text(result, version.display()))
        said = "Copied"
    except tk.TclError:
        said = "Not copied"
    button.configure(text=said)
    button.after(2000, lambda: button.configure(text=COPY_TEXT) if button.winfo_exists() else None)


def review_button(app, body, result) -> None:
    """A check whose findings the owner can accept one by one (it has review_items) gets this button while it reports something.
    With REVIEW_ALWAYS (the button's text) it is there on a green card too."""
    module = app.engine.registry._checks.get(result.check_id)
    always = getattr(module, "REVIEW_ALWAYS", None)
    always = always if isinstance(always, str) else ""
    if result.status not in ("FAIL", "WARN", *(["PASS"] if always else [])) or getattr(app, "_first_scan", False) or not callable(getattr(module, "review_items", None)):
        return
    label = getattr(module, "review_label", None)                    # a check can say that there is nothing to decide now ("") or name the button itself
    label = always or (label() if callable(label) else "Check and accept...")
    if not label:
        return
    row = tk.Frame(body, bg=BG_ROW)
    row.pack(fill="x", pady=(4, 0))
    RoundButton(row, label, lambda: app._open_review(result.check_id, module), bg=COLORS["reviewed_bg"], fg=COLORS["reviewed_fg"],
                font=FONT_LABEL, height=24, padx=12, highlight=shade(COLORS["reviewed_bg"], 1.25)).pack(side="left")


def has_action(app, result) -> bool:
    return isinstance(getattr(app.engine.registry._checks.get(result.check_id), "ACTION", None), str)


def quiet_action(app, result) -> bool:
    """On a green card there is nothing to do, so the button is under Show details. While it works, it is on the card."""
    return has_action(app, result) and result.status == "PASS" and result.check_id not in app._actions


SIGNED = "See what I signed..."


def action_steps(module) -> list:
    """[(label, "done", "now", "later" or "look")]. "look": it can be pressed, and nothing is waiting for it. Most checks have one button; one with more steps says itself which are done and which one is next (its action_steps)."""
    try:
        steps = module.action_steps()
        if sum(state == "now" for _label, state in steps) == 1:
            return steps
    except Exception:                                        # no steps of its own, or they cannot be told now: the one button is always right
        pass
    if not hasattr(module, "action") and callable(getattr(module, "waiting", None)) and not module.waiting():
        return [(SIGNED, "look")]                            # its button signs something, and nothing waits for that
    return [(module.ACTION, "now")]


def action_button(app, body, result) -> None:
    """The button of a check with something to do by hand (it has ACTION). With steps: what is done is ticked and green, what comes later is grey, and one can be pressed."""
    if not has_action(app, result):
        return
    module = app.engine.registry._checks[result.check_id]
    busy = result.check_id in app._actions
    row = tk.Frame(body, bg=body.cget("bg"))
    row.pack(fill="x", pady=(4, 0))
    fill, border, color = badge_colors("PASS")
    for label, state in [("Working. This can take a few minutes", "later")] if busy else action_steps(module):
        quiet = state == "look"
        RoundButton(row, f"\u2713 {label}" if state == "done" else label, lambda: app._run_action(result.check_id, module), bg=COLORS["btn_sec_bg" if quiet else "reviewed_bg"],
                    fg=COLORS["text_primary" if quiet else "reviewed_fg"], font=FONT_LABEL, height=24, padx=12, highlight="" if quiet else shade(COLORS["reviewed_bg"], 1.25), border=COLORS["btn_sec_border"] if quiet else "",
                    state="normal" if state in ("now", "look") else "disabled",
                    disabled={"face": fill, "fg": color, "edge": shade(fill, 0.55), "border": border} if state == "done" else None).pack(side="left", padx=(0, 8))


class GroupButton(RoundButton):
    """The status badge of a group header that can be clicked: a raised button with the face and text of the flat badge.
    A badge face is dark, so the lower edge is drawn in a darker shade of the badge's own border colour to make the raised look show."""

    def _face_colors(self):
        face, fg, edge = super()._face_colors()
        return face, fg, (shade(self._border, 0.6) if self._enabled() and self._border else edge)


class TrayIcon:
    def __init__(self, app):
        self.app = app
        self.icon = None

    def start(self):
        if not TRAY_AVAILABLE:
            return
        img = create_tray_image("gray")
        menu = pystray.Menu(*self._menu_items(self.menu_spec()))
        self.icon = pystray.Icon("EverydayAI-Shield", img, "EverydayAI-Shield — Initializing", menu)
        threading.Thread(target=self.icon.run, daemon=True).start()

    def _menu_items(self, rows):
        """pystray items for the rows of menu_spec; an action that is a list of rows is a submenu."""
        items = []
        for label, action, checked in rows:
            if label is None:
                items.append(pystray.Menu.SEPARATOR)
            elif isinstance(action, list):
                items.append(pystray.MenuItem(label, pystray.Menu(*self._menu_items(action))))
            else:
                items.append(pystray.MenuItem(label, action, default=(label == "Open Dashboard"),
                                              **({"checked": checked} if checked else {})))
        return items

    def menu_spec(self):
        """The right-click menu as (label, action, checked) rows; a label of None is a separator, `checked` is None for a plain item,
        and an action that is a list of rows is a submenu (Help, as in other programs)."""
        return [
            ("Open Dashboard", self._open, None),
            ("Run eShield Scan Now", self._scan_now, None),
            (None, None, None),
            (lambda item: self.app.on_demand_text(), self._toggle_on_demand, lambda item: self.app.on_demand_enabled()),
            (None, None, None),
            ("Help", [("About EverydayAI-Shield", self._about, None), ("Open README", self._open_readme, None)], None),
            (None, None, None),
            ("Restart EverydayAI-Shield", self._restart, None),
            ("Quit EverydayAI-Shield", self._quit, None),
        ]

    def refresh_menu(self):
        """Redraw the menu so the tick of a checked item follows the setting."""
        if self.icon:
            try:
                self.icon.update_menu()
            except Exception:
                pass

    def update(self, status: str, unreviewed: int = 0):
        if not TRAY_AVAILABLE or not self.icon:
            return
        # a clean scan stays amber while there are findings nobody has looked at
        color = TRAY_COLORS.get("WARN" if status == "PASS" and unreviewed else status, "gray")
        self.icon.icon = create_tray_image(color)
        note = f", {unreviewed} unreviewed" if unreviewed else ""
        self.icon.title = f"EverydayAI-Shield — {status}{note}"

    def tell(self, title: str, text: str):
        """A short message of Windows next to the clock."""
        try:
            if self.icon:
                self.icon.notify(text, title)
        except Exception:                                     # only a hint: the window opens as well
            pass

    def _open(self):
        self.app.show_window()

    def _scan_now(self):
        self.app.run_scan_now()

    def _toggle_on_demand(self):
        self.app.toggle_on_demand()

    def _about(self):
        self.app.show_about()

    def _open_readme(self):
        self.app.open_readme()

    def _restart(self):
        self.app.restart_app()

    def _quit(self):
        self.app.quit_app()


# ─── Main Dashboard Window ─────────────────────────────────────────────────────

class EverydayAIShieldApp:
    def __init__(self, debug_minutes=None):
        self.config = load_config(CONFIG_PATH)
        self.logger = setup_logger(LOG_DIR, self.config.get("log_retention_days", 30), debug_minutes is not None)
        self.logger.info(f"Start: {version.display()}, source {build_info.describe(build_info.source_version())}, process {os.getpid()}, administrator: {elevated()}"
                         + (f", --debug: a line about what Shield uses every {debug_minutes:g} minutes" if debug_minutes is not None else ""))
        self.logger.info("Full speed also when the window is not visible: " + ("yes" if full_speed.ask() else "no, Windows decides"))
        self._use_watch = app_log.UseWatch(LOG_DIR, self.logger, debug_minutes)
        self.registry = CheckRegistry(CHECKS_DIR, self.config, self.logger)
        self.engine = ScanEngine(self.registry, self.config, self.logger)
        self.engine.history = History(BASE_DIR / "history" / "findings_history.csv")
        self.engine.add_callback(self._on_scan_complete)
        self.engine.add_progress(self._on_scan_progress)
        self._actions = {}                       # check id -> what its button started, while it runs
        self._first_scan = True                  # cards that arrive during the first scan have no Acknowledge button yet

        self.root = tk.Tk()
        gui_gc.automatic_off()                      # old window parts are cleaned up on this thread only: see run()
        self.root.title("EverydayAI-Shield — AI Security Monitor Tool")
        self.root.geometry("{}x{}".format(*WINDOW["monitor"][0]))
        self.root.minsize(*WINDOW["monitor"][1])
        self.root.configure(bg=BG_MAIN)
        try:
            self.root.iconbitmap(str(ICON_ICO))
        except tk.TclError:
            pass  # icon file missing: keep the default Tk icon
        self.root.protocol("WM_DELETE_WINDOW", self._hide_window)
        self.root.report_callback_exception = self._log_gui_error   # a failing button or callback leaves a line in the log

        self._build_ui()
        self._old, self._old_time = last_state.load(LAST_STATE, CheckResult, set(self.registry.check_ids))      # shown until the first scan is complete
        if self._old:
            self._render_cards(self._old)
            self._show_status(last_state.overall(self._old))
            self.tab_bar.set_right_text(f"Results of {self._old_time}. A new scan starts soon")
        else:
            tk.Label(self.cards_frame, text="The first scan is running. Cards appear here as the checks finish.", font=FONT_BODY,
                     fg=COLORS["text_muted"], bg=BG_MAIN, anchor="w", padx=16, pady=16).pack(fill="x")

        self.tray = TrayIcon(self)
        self.tray.start()
        if self._old:
            self._update_tray(last_state.overall(self._old))

        self.logger.info(f"The window is ready. Checks loaded: {len(self.registry.check_ids)}")
        self._use_watch.start()
        self.root.after(QUIET_START_MS if self._old else FIRST_SCAN_DELAY_MS, self._start_scanning)       # the window with its tabs and buttons is drawn first

    def _start_scanning(self):
        self.engine.start()
        self.engine.run_now()

    def _look_for_questions(self):
        """A chat that asks for a yes waits for it now, not at the next scan. So one small folder is looked at every few seconds; a new question opens the window for all signatures."""
        now = questions.Questions().names() if "command_approvals" in to_sign.sources(self._sources(), self.config) else set()
        new, self._questions_seen = now - getattr(self, "_questions_seen", set()), now
        if new:
            self.logger.info(f"{len(new)} new question(s) of a chat")
            self.tray.tell("A chat asks for your yes", "EverydayAI-Shield shows what it asks for.")
            self.show_window()
            self.open_sign_window("command_approvals")
        self.root.after(QUESTIONS_EVERY_MS, self._look_for_questions)

    def _log_gui_error(self, exc_type, exc, tb):
        """Tk shows errors in callbacks only on stderr, which is hidden when the app runs without a console. Log them."""
        import traceback
        try:
            self.logger.error("GUI error: " + "".join(traceback.format_exception(exc_type, exc, tb)).strip())
        except Exception:
            pass

    # ─── UI Construction ──────────────────────────────────────────────────────

    def _build_ui(self):
        self._build_header()
        self._build_tabs()
        self._build_status_bar()
        self.root.bind("<F1>", self._show_about)

    def _build_header(self):
        header = tk.Frame(self.root, bg=BG_SURFACE, pady=12)
        header.pack(fill="x", side="top")

        # Logo / title: the program icon in front of the name; the text shield if the icon cannot be loaded
        self._header_logo = header_logo(HEADER_LOGO_SIZE)   # keep a reference or Tk drops the image
        if self._header_logo is not None:
            tk.Label(header, image=self._header_logo, bg=BG_SURFACE).pack(side="left", padx=(16, 8))
            tk.Label(header, text="EverydayAI-Shield", font=("Segoe UI", 16, "bold"),
                     fg=ACCENT, bg=BG_SURFACE).pack(side="left", padx=(0, 16))
        else:
            tk.Label(header, text="🛡 EverydayAI-Shield", font=("Segoe UI", 16, "bold"),
                     fg=ACCENT, bg=BG_SURFACE).pack(side="left", padx=16)
        tk.Label(header, text="AI Security Monitor Tool", font=FONT_BODY,
                 fg=COLORS["text_muted"], bg=BG_SURFACE).pack(side="left")

        # Right side: [Scan Now] [status] [Ack-All], the same height, 8px apart. "Last scan" is at the right end of the
        # tab row below. Ack-All (clears every waiting warning) is packed first so it ends up at the far right.
        right = tk.Frame(header, bg=BG_SURFACE)
        right.pack(side="right", padx=16)
        self.ack_all_btn = RoundButton(right, "Ack-All", lambda: self._acknowledge_all(),
                                       bg=ACK_ALL["face"], fg=ACK_ALL["fg"], highlight=ACK_ALL["highlight"],
                                       disabled=ACK_ALL["disabled"], font=FONT_BTN, height=HEADER_CONTROL_H,
                                       padx=12, min_width=80, state="disabled")
        self.ack_all_btn.pack(side="right")
        fill, border, text = badge_colors("INITIALIZING")
        self.status_badge = RoundBadge(right, "INITIALIZING", bg=fill, fg=text, border=border, font=FONT_BTN,
                                       height=HEADER_CONTROL_H, padx=12, min_width=80, reserve=SHADOW)
        self.status_badge.pack(side="right", padx=8)
        RoundButton(right, "▶ Scan Now", self.run_scan_now, bg=COLORS["scan_bg"], fg="#ffffff",
                    highlight=COLORS["scan_highlight"], font=FONT_BTN, height=HEADER_CONTROL_H, padx=12,
                    min_width=96).pack(side="right")

    def _build_tabs(self):
        ttk.Style().theme_use("clam")      # the theme must be set before style_scrollbar() changes its layout

        self.tab_bar = TabBar(self.root, TAB_NAMES, command=self._select_tab, bar_bg=COLORS["bg_tab_bar"],
                              inactive_bg=COLORS["bg_tab_inactive"], active_bg=COLORS["bg_tab_active"],
                              border=COLORS["divider"], accent=COLORS["tab_accent"], fg=COLORS["text_muted"],
                              active_fg="#ffffff", font=FONT_HEAD, right_text="Last scan: —",
                              right_fg=COLORS["text_muted"], right_font=FONT_LABEL)
        self.tab_bar.pack(side="top", fill="x")
        self.tab_content = tk.Frame(self.root, bg=BG_MAIN)
        self.tab_content.pack(fill="both", expand=True)

        # Tab 1: Dashboard
        self.dash_frame = tk.Frame(self.tab_content, bg=BG_MAIN)
        self._build_dashboard_tab()

        # Tab 2: Logs
        self.log_frame = tk.Frame(self.tab_content, bg=BG_MAIN)
        self._build_log_tab()

        # Tab 3: approvals written down by AI tools, and the evidence report
        self.evidence_frame = tk.Frame(self.tab_content, bg=BG_MAIN)
        self.evidence_tab = EvidenceTab(self.root, self.evidence_frame, self.logger, self._scroll_router(), style_scrollbar(ttk.Style()), sign=self.open_sign_window,
                                        others=lambda: to_sign.count(self._sources(but="own_signature"), self.config))

        # Tab 4: Config
        self.cfg_frame = tk.Frame(self.tab_content, bg=BG_MAIN)
        self._build_config_tab()

        self.tab_frames = dict(zip(TAB_NAMES, (self.dash_frame, self.log_frame, self.evidence_frame, self.cfg_frame)))
        self._active_tab = None
        self._select_tab(TAB_NAMES[0])

    def _select_tab(self, name):
        for tab, frame in self.tab_frames.items():
            if tab != name:
                frame.pack_forget()
        self.tab_frames[name].pack(fill="both", expand=True)
        self._active_tab = name
        self.tab_bar.select(name)
        if name == "AI Evidence":
            self.evidence_tab.refresh()         # read only when the tab is opened

    def _build_dashboard_tab(self):
        # Ack-All is in the header next to the status badge and "Last scan" is the flat text at the right end of the tab row (see
        # TabBar). The one slim bar here holds the view controls: the status filter on the left, the count summary on the right.
        self._build_view_bar()
        # Scrollable canvas for the alert rows. The slim scrollbar appears only while the rows are taller than the window,
        # so with everything visible the rows use the full width.
        canvas = tk.Canvas(self.dash_frame, bg=BG_MAIN, highlightthickness=0, yscrollincrement=30)
        self._dash_canvas = canvas
        scrollbar = AutoScrollbar(self.dash_frame, orient="vertical", command=canvas.yview,
                                  style=style_scrollbar(ttk.Style()))
        self.cards_frame = tk.Frame(canvas, bg=BG_MAIN)

        self.cards_frame.bind("<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        cards_window = canvas.create_window((0, 0), window=self.cards_frame, anchor="nw")
        # Keep the row column as wide as the canvas (the window minus the scrollbar, when it shows)
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(cards_window, width=e.width))
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.attach(side="right", fill="y")

        # Mouse wheel and keys scroll the list while the Dashboard tab is showing and the list overflows. One router serves every tab
        # (Tk keeps a single window-wide binding per event, so each tab binding its own would replace the other).
        self._scroll_router().register("Dashboard", canvas)

        self.check_cards = {}  # check_id -> dict of card widgets

    def _build_view_bar(self):
        """Status filter (drop-down) and the count summary, in a slim bar above the alert list."""
        self._dash_filter = tk.StringVar(value=dashboard_view.read_filter(self.config))   # the last choice; the first redraw resets one that is gone
        self._dash_filter_last = self._dash_filter.get()
        self._dash_collapsed = dashboard_view.read_collapsed(self.config)
        self._dash_groups = []
        bar = tk.Frame(self.dash_frame, bg=COLORS["bg_toolbar"], padx=16, pady=6)
        bar.pack(side="top", fill="x")
        tk.Label(bar, text="Show:", font=FONT_LABEL, fg=COLORS["text_muted"], bg=COLORS["bg_toolbar"]).pack(side="left")
        self._dash_menu = tk.Menu(self.root, tearoff=0, bg=COLORS["bg_input"], fg=COLORS["text_primary"],
                                  activebackground=COLORS["bg_select"], activeforeground=COLORS["text_primary"],
                                  selectcolor=COLORS["text_primary"], bd=0, font=FONT_LABEL)
        self._dash_dropdown = Dropdown(bar, self._dash_filter, self._dash_menu, dashboard_view.filter_values([]),
                                       bg=COLORS["bg_input"], fg=COLORS["text_primary"], font=FONT_LABEL,
                                       border=COLORS["input_border"], height=HEADER_CONTROL_H)
        self._dash_dropdown.pack(side="left", padx=(8, 0))
        self.dash_summary = tk.Label(bar, text=dashboard_view.summary([]), font=FONT_LABEL, fg=COLORS["text_muted"],
                                     bg=COLORS["bg_toolbar"])
        self.dash_summary.pack(side="right")
        tk.Frame(self.dash_frame, bg=COLORS["divider"], height=1).pack(side="top", fill="x")
        self._rebuild_filter_menu([])

    def _rebuild_filter_menu(self, groups):
        """The menu lists Show All, Needs attention, then every status with its count; the chosen one is ticked."""
        menu = self._dash_menu
        menu.delete(0, "end")
        labels = dashboard_view.filter_labels(groups)
        for n, value in enumerate(dashboard_view.filter_values(groups)):
            if n == 2:
                menu.add_separator()
            menu.add_radiobutton(label=labels[value], variable=self._dash_filter, value=value,
                                 command=self._on_dash_filter)

    def _results(self) -> list:
        """What the Dashboard shows: the newest scan, or the results from before the start until there is one."""
        return self.engine.last_results or getattr(self, "_old", [])

    def _on_dash_filter(self):
        new = self._dash_filter.get()
        if new != self._dash_filter_last:
            self.logger.info(f"Dashboard view: filter {self._dash_filter_last} -> {new}")
            self._dash_filter_last = new
            saved, why = dashboard_view.save_filter_local(CONFIG_PATH, new)
            if not saved:
                self.logger.warning(f"Dashboard view: the filter was not saved ({why})")
        self._render_cards(self._results())

    def _toggle_group(self, status):
        """Fold or open one status group; the choice is saved (settings survive a restart)."""
        before = self._dash_collapsed
        self._dash_collapsed = dashboard_view.normalize_collapsed(dashboard_view.toggled(before, status))
        self.logger.info(f"Dashboard view: folded groups {before} -> {self._dash_collapsed}")
        saved, why = dashboard_view.save_collapsed_local(CONFIG_PATH, self._dash_collapsed)
        if not saved:
            self.logger.warning(f"Dashboard view: the folded groups were not saved ({why})")
        top = self._dash_canvas.yview()[0]
        self._render_cards(self._results())
        self.root.update_idletasks()
        self._dash_canvas.yview_moveto(top)

    def _build_log_tab(self):
        controls = tk.Frame(self.log_frame, bg=BG_MAIN, pady=6)
        controls.pack(fill="x", padx=12)

        tk.Label(controls, text="Live Log", font=FONT_TITLE,
                 fg="#fff", bg=BG_MAIN).pack(side="left")

        RoundButton(controls, "Clear", self._clear_log, bg=NEUTRAL_BTN, fg=COLORS["text_body"], font=FONT_LABEL,
                    height=24, padx=14).pack(side="right", padx=4)

        RoundButton(controls, "Open Log File", self._open_log_file, bg=NEUTRAL_BTN, fg=COLORS["text_body"], font=FONT_LABEL,
                    height=24, padx=14).pack(side="right", padx=4)

        self.log_box = scrolledtext.ScrolledText(
            self.log_frame, bg=COLORS["bg_detail"], fg=COLORS["text_body"],
            font=FONT_MONO, relief="flat", padx=10, pady=8,
            state="disabled", wrap="none"
        )
        self.log_box.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        # Color tags
        self.log_box.tag_config("INFO",    foreground=COLORS["text_muted"])
        self.log_box.tag_config("WARNING", foreground=STATUS_COLORS["WARN"])
        self.log_box.tag_config("ERROR",   foreground=STATUS_COLORS["FAIL"])
        self.log_box.tag_config("CRITICAL",foreground=SEVERITY["CRITICAL"])
        self.log_box.tag_config("DEBUG",   foreground=COLORS["text_hint"])

        # Hook into logger
        self._setup_log_handler()

    def _scroll_router(self):
        """The window-wide wheel and key scrolling: made on first use, then shared by the tabs that scroll."""
        if getattr(self, "_router", None) is None:
            self._router = ScrollRouter(lambda: getattr(self, "_active_tab", None))
            self._router.install(self.root)
        return self._router

    def _build_config_tab(self):
        # Title line: the title at the left; the scan interval and Save & Apply at the right, on the same line.
        head = tk.Frame(self.cfg_frame, bg=BG_MAIN)
        head.pack(fill="x", padx=16, pady=(12, 4))
        tk.Label(head, text="Check Configuration",
                 font=FONT_TITLE, fg="#fff", bg=BG_MAIN).pack(side="left")
        RoundButton(head, "Save & Apply", self._save_config_changes, bg=ACCENT, fg="#fff", font=FONT_HEAD,
                    height=30, padx=18).pack(side="right")
        self._interval_var = tk.IntVar(value=self.config.get("scan_interval_seconds", 60))
        interval_spin = tk.Spinbox(head, from_=15, to=3600,
                                   textvariable=self._interval_var,
                                   width=6, font=FONT_BODY,
                                   bg=BG_SURFACE, fg="#fff",
                                   command=self._save_config_changes)
        interval_spin.pack(side="right", padx=(8, 16))
        tk.Label(head, text="Scan interval (seconds):",
                 font=FONT_BODY, fg=COLORS["text_muted"], bg=BG_MAIN).pack(side="right")

        note = tk.Frame(self.cfg_frame, bg=BG_MAIN)
        note.pack(fill="x", padx=16, pady=(0, 8))
        RoundButton(note, "↺ Reload All Checks", self._reload_checks, bg=NEUTRAL_BTN, fg=COLORS["text_body"], font=FONT_LABEL,
                    height=24, padx=12).pack(side="right")
        tk.Label(note, text="Toggle checks on/off. Changes take effect on next scan.",
                 font=FONT_LABEL, fg=COLORS["text_muted"], bg=BG_MAIN).pack(side="left")

        # The switches live in variables that outlive the rows: the rows are redrawn when the view changes, the switches keep their value.
        checks_cfg = self.config.get("checks", {})
        self._check_vars = {check_id: tk.BooleanVar(value=cfg.get("enabled", True)) for check_id, cfg in checks_cfg.items()}
        self._cfg_groups = config_view.group(config_view.entries_from(checks_cfg))
        self._build_config_view_bar()

        # Scrollable list; the slim scrollbar shows only while the rows are taller than the window (as on the Dashboard)
        scroll_canvas = tk.Canvas(self.cfg_frame, bg=BG_MAIN, highlightthickness=0, yscrollincrement=30)
        vsb = AutoScrollbar(self.cfg_frame, orient="vertical", command=scroll_canvas.yview,
                            style=style_scrollbar(ttk.Style()))
        inner = tk.Frame(scroll_canvas, bg=BG_MAIN)
        inner.bind("<Configure>",
                   lambda e: scroll_canvas.configure(scrollregion=scroll_canvas.bbox("all")))
        inner_window = scroll_canvas.create_window((0, 0), window=inner, anchor="nw")
        scroll_canvas.bind("<Configure>", lambda e: scroll_canvas.itemconfigure(inner_window, width=e.width))
        scroll_canvas.configure(yscrollcommand=vsb.set)
        scroll_canvas.pack(side="left", fill="both", expand=True)
        vsb.attach(side="right", fill="y")
        self._scroll_router().register("Configure", scroll_canvas)
        self._cfg_canvas, self._cfg_inner = scroll_canvas, inner
        self._render_config_rows()

    def _build_config_view_bar(self):
        """Show: filter (drop-down), a search box and the count line, in a slim bar above the check list (as on the Dashboard)."""
        bar_bg = COLORS["bg_toolbar"]
        self._cfg_filter = tk.StringVar(value=config_view.valid_filter(
            dashboard_view.read_filter(self.config, config_view.SETTING_KEY), self._cfg_groups))
        self._cfg_filter_last = self._cfg_filter.get()
        self._cfg_collapsed = dashboard_view.read_collapsed(self.config, config_view.SETTING_KEY, config_view.DEFAULT_COLLAPSED)
        self._cfg_query = tk.StringVar(value="")
        self._cfg_shown = []
        self._cfg_notes, self._cfg_names = {}, {}
        bar = tk.Frame(self.cfg_frame, bg=bar_bg, padx=16, pady=6)
        bar.pack(fill="x")
        tk.Label(bar, text="Show:", font=FONT_LABEL, fg=COLORS["text_muted"], bg=bar_bg).pack(side="left")
        self._cfg_menu = tk.Menu(self.root, tearoff=0, bg=COLORS["bg_input"], fg=COLORS["text_primary"],
                                 activebackground=COLORS["bg_select"], activeforeground=COLORS["text_primary"],
                                 selectcolor=COLORS["text_primary"], bd=0, font=FONT_LABEL)
        Dropdown(bar, self._cfg_filter, self._cfg_menu, config_view.filter_values(self._cfg_groups),
                 bg=COLORS["bg_input"], fg=COLORS["text_primary"], font=FONT_LABEL,
                 border=COLORS["input_border"], height=HEADER_CONTROL_H).pack(side="left", padx=(8, 0))
        tk.Label(bar, text="Search:", font=FONT_LABEL, fg=COLORS["text_muted"], bg=bar_bg).pack(side="left", padx=(16, 0))
        self._cfg_search = tk.Entry(bar, textvariable=self._cfg_query, width=22, font=FONT_BODY, bg=COLORS["bg_input"],
                                    fg=COLORS["text_primary"], insertbackground=COLORS["text_primary"], relief="flat",
                                    highlightthickness=1, highlightbackground=COLORS["input_border"], highlightcolor=ACCENT)
        self._cfg_search.pack(side="left", padx=(8, 0), ipady=3)
        self._cfg_search.bind("<Escape>", lambda e: self._cfg_query.set(""))
        self._cfg_query.trace_add("write", lambda *_: self._on_cfg_view_change())
        self._cfg_summary = tk.Label(bar, text="", font=FONT_LABEL, fg=COLORS["text_muted"], bg=bar_bg)
        self._cfg_summary.pack(side="right")
        tk.Frame(self.cfg_frame, bg=COLORS["divider"], height=1).pack(fill="x")

    def _cfg_enabled(self):
        """check_id -> True/False as the switches show now (the file is only written when a switch is clicked)."""
        return {check_id: var.get() for check_id, var in self._check_vars.items()}

    def _on_cfg_filter(self):
        new = self._cfg_filter.get()
        if new != self._cfg_filter_last:
            self.logger.info(f"Configure view: filter {self._cfg_filter_last} -> {new}")
            self._cfg_filter_last = new
            saved, why = dashboard_view.save_filter_local(CONFIG_PATH, new, section=config_view.SETTING_KEY)
            if not saved:
                self.logger.warning(f"Configure view: the filter was not saved ({why})")
        self._on_cfg_view_change()

    def _on_cfg_view_change(self):
        """A new filter or search text: redraw from the top. (The search text is not saved or logged.)"""
        self._render_config_rows()
        self._cfg_canvas.yview_moveto(0)

    def _toggle_cfg_group(self, severity):
        """Fold or open one severity group; the choice is saved (settings survive a restart)."""
        before = self._cfg_collapsed
        self._cfg_collapsed = dashboard_view.normalize_collapsed(dashboard_view.toggled(before, severity))
        self.logger.info(f"Configure view: folded groups {before} -> {self._cfg_collapsed}")
        saved, why = dashboard_view.save_collapsed_local(CONFIG_PATH, self._cfg_collapsed, section=config_view.SETTING_KEY)
        if not saved:
            self.logger.warning(f"Configure view: the folded groups were not saved ({why})")
        top = self._cfg_canvas.yview()[0]
        self._render_config_rows()
        self.root.update_idletasks()
        self._cfg_canvas.yview_moveto(top)

    def _on_check_toggled(self, check_id):
        """A switch was clicked: save it, then bring the counts, the drop-down and the greyed name up to date. The row stays where it is
        (it does not vanish from an Enabled or Disabled view under the mouse); the next change of view redraws the list."""
        self._save_config_changes()
        self._refresh_config_counts()
        name = self._cfg_names.get(check_id)
        if name is not None:
            name.configure(fg="#fff" if self._check_vars[check_id].get() else COLORS["text_muted"])
        if check_id == on_demand_setting.CHECK_ID:
            self._show_on_demand()
            self.tray.refresh_menu()

    def _refresh_config_counts(self):
        enabled = self._cfg_enabled()
        self._cfg_summary.configure(text=config_view.summary(self._cfg_groups, enabled, self._cfg_shown, self._cfg_filter.get(),
                                                             self._cfg_query.get()))
        menu = self._cfg_menu
        menu.delete(0, "end")
        labels = config_view.filter_labels(self._cfg_groups, enabled)
        for n, value in enumerate(config_view.filter_values(self._cfg_groups)):
            if n == 3:
                menu.add_separator()
            menu.add_radiobutton(label=labels[value], variable=self._cfg_filter, value=value, command=self._on_cfg_filter)
        for group in self._cfg_groups:
            note = self._cfg_notes.get(group.severity)
            if note is not None:
                note.configure(text=config_view.group_note(group, enabled))

    def _render_config_rows(self):
        """Draw the groups and rows that the filter and the search text allow. The Enabled boxes keep their variables."""
        for w in self._cfg_inner.winfo_children():
            w.destroy()
        self._cfg_notes, self._cfg_names = {}, {}
        selected, query = self._cfg_filter.get(), self._cfg_query.get()
        shown = config_view.visible(self._cfg_groups, self._cfg_enabled(), selected, query, self._cfg_collapsed)
        self._cfg_shown = shown
        foldable = not config_view.forced_open(selected, query)
        if not shown:
            tk.Label(self._cfg_inner, text=config_view.empty_text(selected, query), font=FONT_BODY, fg=COLORS["text_muted"],
                     bg=BG_MAIN).pack(anchor="w", padx=16, pady=16)
        name_width = min(36, max([len(e.check_id) for g in self._cfg_groups for e in g.items] + [10]))
        for group, expanded in shown:
            self._render_cfg_group_header(group, expanded, foldable)
            if expanded:
                for entry in group.items:
                    self._render_cfg_row(entry, name_width)
        self._refresh_config_counts()

    def _render_cfg_group_header(self, group, expanded, foldable):
        """One line per severity: fold arrow, the severity badge (a raised button when it folds) and how many checks it holds."""
        bg = COLORS["bg_toolbar"]
        row = tk.Frame(self._cfg_inner, bg=bg, padx=16, pady=5, highlightthickness=1, highlightbackground=bg, highlightcolor=ACCENT)
        row.pack(fill="x")
        arrow = tk.Label(row, text=("▾" if expanded else "▸") if foldable else " ", font=FONT_LABEL, fg=COLORS["text_muted"],
                         bg=bg, width=2)
        arrow.pack(side="left")
        color = SEVERITY.get(group.severity, COLORS["text_muted"])
        fill, border = config_view.tint(color, bg, 0.16), config_view.tint(color, bg, 0.6)
        if foldable:
            badge = GroupButton(row, group.severity, lambda s=group.severity: self._toggle_cfg_group(s), bg=fill, fg=color,
                                border=border, highlight=shade(border, 1.3), font=FONT_BADGE, height=22, padx=10, min_width=72)
        else:
            badge = RoundBadge(row, group.severity, bg=fill, fg=color, border=border, font=FONT_BADGE, height=22, padx=10,
                               min_width=72)
        badge.pack(side="left")
        note = tk.Label(row, text=config_view.group_note(group, self._cfg_enabled()), font=FONT_LABEL, fg=COLORS["text_muted"], bg=bg)
        note.pack(side="left", padx=(10, 0))
        self._cfg_notes[group.severity] = note
        if foldable:
            for w in (row, arrow, note):
                w.configure(cursor="hand2")
                w.bind("<Button-1>", lambda e, s=group.severity: self._toggle_cfg_group(s))
            row.configure(takefocus=1)
            for key in ("<Return>", "<space>"):
                row.bind(key, lambda e, s=group.severity: self._toggle_cfg_group(s))
        tk.Frame(self._cfg_inner, bg=COLORS["divider"], height=1).pack(fill="x")

    def _render_cfg_row(self, entry, name_width):
        """One grid row per check: name | description (takes the spare width and wraps) | Enabled.
        The description is the only column that gives way, so the Enabled box cannot be pushed out of the row."""
        check_id = entry.check_id
        row = tk.Frame(self._cfg_inner, bg=BG_CARD, pady=8, padx=12)
        row.pack(fill="x", padx=(GROUP_INDENT, 12), pady=3)
        row.grid_columnconfigure(1, weight=1)
        var = self._check_vars[check_id]
        name = tk.Label(row, text=check_id, font=FONT_HEAD, fg="#fff" if var.get() else COLORS["text_muted"], bg=BG_CARD,
                        width=name_width, anchor="w")
        name.grid(row=0, column=0, sticky="nw")
        self._cfg_names[check_id] = name
        desc = tk.Label(row, text=entry.description, font=FONT_LABEL, fg=COLORS["text_muted"], bg=BG_CARD,
                        anchor="w", justify="left", wraplength=240)
        desc.grid(row=0, column=1, sticky="we", padx=12)
        desc.bind("<Configure>", lambda e, lbl=desc: lbl.configure(wraplength=max(120, e.width - 4)))
        cb = tk.Checkbutton(row, variable=var, bg=BG_CARD, activebackground=BG_CARD, fg="#fff", selectcolor=BG_MAIN,
                            text="Enabled", font=FONT_LABEL, command=lambda c=check_id: self._on_check_toggled(c))
        cb.grid(row=0, column=2, sticky="ne")
        if check_id == on_demand_setting.CHECK_ID:
            self._render_on_demand_switch(row)
        if check_id == ai_block.CHECK_ID:
            self._render_ai_block(row)

    def _render_on_demand_switch(self, row):
        """The Defender scan is a step of the download guard, so its switch sits inside the guard's row, under the guard's own switch."""
        self._od_var = tk.BooleanVar(value=on_demand_setting.wanted(self.config))
        tk.Label(row, text=f"└ {on_demand_setting.FULL_NAME}", font=FONT_LABEL, fg=COLORS["text_body"], bg=BG_CARD,
                 anchor="w").grid(row=1, column=0, columnspan=2, sticky="w", padx=(12, 0), pady=(8, 0))
        self._od_box = tk.Checkbutton(row, variable=self._od_var, bg=BG_CARD, activebackground=BG_CARD, fg="#fff", selectcolor=BG_MAIN,
                                      disabledforeground=COLORS["text_hint"], text="On", font=FONT_LABEL,
                                      command=lambda: self._set_on_demand(self._od_var.get(), "Configure tab"))
        self._od_box.grid(row=1, column=2, sticky="nw", pady=(8, 0))
        self._od_note = tk.Label(row, font=FONT_LABEL, fg=COLORS["text_muted"], bg=BG_CARD, anchor="w", justify="left", wraplength=240)
        self._od_note.grid(row=2, column=0, columnspan=3, sticky="we", padx=(26, 0))
        self._od_note.bind("<Configure>", lambda e, lbl=self._od_note: lbl.configure(wraplength=max(120, e.width - 4)))
        self._show_on_demand()

    # ---- AI services cut off from the network (ai_block.py)

    def _render_ai_block(self, row):
        """One line per AI service that is installed or chosen: its state, a Block box, and Apply while Windows' rules differ from the setting."""
        self._ab_row, self._ab_vars = row, {}
        box = tk.Frame(row, bg=BG_CARD)
        box.grid(row=1, column=0, columnspan=3, sticky="we", padx=(12, 0), pady=(8, 0))
        box.grid_columnconfigure(1, weight=1)
        self._ab_box = box
        self._fill_ai_block()

    def _fill_ai_block(self):
        box = getattr(self, "_ab_box", None)
        if box is None or not box.winfo_exists():
            return
        for w in box.winfo_children():
            w.destroy()
        try:
            looks = ai_block.look_all(self.config)
        except (ImportError, OSError, ValueError, KeyError, TypeError) as exc:
            tk.Label(box, text=f"The rules could not be read ({type(exc).__name__})", font=FONT_LABEL, fg=COLORS["text_muted"],
                     bg=BG_CARD, anchor="w").grid(row=0, column=0, columnspan=4, sticky="w")
            return
        shown = [one for one in looks if one.programs or one.service.sites or one.state != "off"]
        for n, one in enumerate(shown):
            tk.Label(box, text=f"└ {one.service.name}", font=FONT_LABEL, fg=COLORS["text_body"], bg=BG_CARD, anchor="w").grid(row=n, column=0, sticky="nw", pady=2)
            note = tk.Label(box, text=ai_block.STATUS[one.state], font=FONT_LABEL, fg=COLORS["text_muted"], bg=BG_CARD, anchor="w", justify="left", wraplength=240)
            note.grid(row=n, column=1, sticky="we", padx=12, pady=2)
            note.bind("<Configure>", lambda e, lbl=note: lbl.configure(wraplength=max(120, e.width - 4)))
            if one.state in ("apply", "remove"):
                RoundButton(box, "Apply", lambda i=one.service.id: self._change_ai_block(i, None), bg=COLORS["reviewed_bg"], fg=COLORS["reviewed_fg"],
                            font=FONT_LABEL, height=22, padx=10, highlight=shade(COLORS["reviewed_bg"], 1.25)).grid(row=n, column=2, sticky="ne", padx=(0, 8))
            var = self._ab_vars[one.service.id] = tk.BooleanVar(value=one.wanted)
            tk.Checkbutton(box, variable=var, bg=BG_CARD, activebackground=BG_CARD, fg="#fff", selectcolor=BG_MAIN, text="Block", font=FONT_LABEL,
                           command=lambda i=one.service.id: self._change_ai_block(i, self._ab_vars[i].get())).grid(row=n, column=3, sticky="ne")
        others = [one.service.name for one in looks if one not in shown]
        if others:
            tk.Label(box, text="Not installed here: " + ", ".join(others), font=FONT_LABEL, fg=COLORS["text_hint"], bg=BG_CARD,
                     anchor="w").grid(row=len(shown), column=0, columnspan=4, sticky="w", pady=(4, 0))

    def _change_ai_block(self, service_id, turn_on):
        """The Block box (True or False) or the Apply button (None): show the exact rules, ask, write the yes down, then change the firewall."""
        if getattr(self, "_ab_busy", False):
            self._fill_ai_block()
            return
        try:
            service = next(s for s in ai_block.load_services() if s.id == service_id)
            on = service_id in ai_block.wanted(self.config) if turn_on is None else turn_on
            one = ai_block.look(service, on, ai_block.read_rules(), ai_block.programs_of(service), ai_block.read_pages())
            if not one.done and not messagebox.askyesno(f"Block {service.name}" if on else f"Unblock {service.name}",
                                                        ai_block.preview(one) + "\n\nGo ahead?", parent=self.root):
                self.logger.info(f"AI service block: {service_id}: not confirmed, nothing changed")
                self._fill_ai_block()
                return
            if not one.done:
                ai_block.record_approval(one)
        except (ai_block.BlockError, ImportError, OSError, ValueError, KeyError, TypeError, StopIteration) as exc:
            self._ai_block_done(service_id, str(exc) if isinstance(exc, ai_block.BlockError) else f"This could not be prepared ({type(exc).__name__}). Nothing was changed.")
            return
        if ai_block.set_wanted(self.config, service_id, on):
            self.logger.info(f"setting: ai_service_block.block: {service_id}: {'off' if on else 'on'} -> {'on' if on else 'off'}")
            try:
                save_config(self.config, CONFIG_PATH)
            except OSError as exc:
                self.logger.error(f"AI service block: could not save config.json ({type(exc).__name__}); the setting lasts until restart")
        if one.done:
            self._ai_block_done(service_id, "")
            return
        self._ab_busy = True
        threading.Thread(target=self._apply_ai_block, args=(one,), daemon=True).start()

    def _apply_ai_block(self, one):
        """In its own thread: Windows' question for administrator rights may stay open for a while."""
        try:
            ai_block.apply(one)
            problem = ""
        except ai_block.BlockError as exc:
            problem = str(exc)
        except Exception as exc:
            problem = f"The change failed ({type(exc).__name__})."
        self.root.after(0, lambda: self._ai_block_done(one.service.id, problem, one))

    def _ai_block_done(self, service_id, problem, one=None):
        self._ab_busy = False
        if problem:
            self.logger.warning(f"AI service block: {service_id}: {problem}")
        elif one is not None:
            self.logger.info(f"AI service block: {service_id}: firewall rules +{len(one.add)} -{len(one.remove)}, web sites +{len(one.pages_add)} -{len(one.pages_remove)}")
        self._fill_ai_block()
        if problem:
            messagebox.showwarning("AI service block", problem, parent=self.root)
        else:
            self.engine.run_now(changed=True)

    def _build_status_bar(self):
        bar = tk.Frame(self.root, bg=BG_SURFACE, height=24)
        bar.pack(fill="x", side="bottom")
        bar.pack_propagate(False)

        self.status_bar_lbl = tk.Label(bar,
            text=f"{version.display()} | Checks: 0 loaded",
            font=("Segoe UI", 8), fg=COLORS["text_hint"], bg=BG_SURFACE)
        self.status_bar_lbl.pack(side="left", padx=10)

        self.about_lbl = tk.Label(bar, text="About (F1)", font=("Segoe UI", 8, "underline"), cursor="hand2",
                                  fg=COLORS["text_hint"], bg=BG_SURFACE)
        self.about_lbl.pack(side="right", padx=10)
        self.about_lbl.bind("<Button-1>", self._show_about)
        self.about_lbl.bind("<Enter>", lambda e: self.about_lbl.configure(fg=COLORS["text_muted"]))
        self.about_lbl.bind("<Leave>", lambda e: self.about_lbl.configure(fg=COLORS["text_hint"]))

        if not TRAY_AVAILABLE:
            tk.Label(bar, text="⚠ pystray/Pillow not installed — tray icon disabled",
                     font=("Segoe UI", 8), fg=STATUS_COLORS["WARN"], bg=BG_SURFACE).pack(side="right", padx=10)

    # ─── Log Handler ──────────────────────────────────────────────────────────

    def _setup_log_handler(self):
        """The handler only queues the lines (gui_log.py); the window fetches them in _poll_log. It must never call Tk itself: any thread may log."""
        self._log_queue = QueueLogHandler()
        self._log_queue.setFormatter(logging.Formatter("%(asctime)s | %(levelname)-8s | %(message)s", datefmt="%H:%M:%S"))
        logging.getLogger("EverydayAI-Shield").addHandler(self._log_queue)

    def _show_log_lines(self):
        lines = self._log_queue.fetch()
        if lines:
            self.log_box.configure(state="normal")
            for text, level in lines:
                self.log_box.insert("end", text + "\n", level)
            self.log_box.see("end")
            self.log_box.configure(state="disabled")

    def _poll_log(self):
        self._show_log_lines()
        self.root.after(LOG_POLL_MS, self._poll_log)

    # ─── Card Rendering ───────────────────────────────────────────────────────

    def _render_cards(self, results: list):
        # Clear existing
        for widget in self.cards_frame.winfo_children():
            widget.destroy()
        self.check_cards.clear()

        # Group by status (worst first), filtered by the drop-down; PASS and SKIP are folded by default (dashboard_view.py)
        groups = dashboard_view.group(results)
        self._dash_groups = groups
        selected = dashboard_view.valid_filter(self._dash_filter.get(), groups)
        if selected != self._dash_filter.get():
            self._dash_filter.set(selected)
            self._dash_filter_last = selected
        self._rebuild_filter_menu(groups)
        self.dash_summary.configure(text=dashboard_view.summary(groups, selected))
        shown = dashboard_view.visible(groups, selected, self._dash_collapsed)
        if not shown:
            tk.Label(self.cards_frame, text=dashboard_view.empty_text(selected), font=FONT_BODY, fg=COLORS["text_muted"],
                     bg=BG_MAIN, anchor="w", padx=16, pady=16).pack(fill="x")
        for g, expanded in shown:
            self._render_group_header(g, expanded, foldable=selected in (dashboard_view.FILTER_ALL, dashboard_view.FILTER_ATTENTION))
            if expanded:
                for r in g.items:
                    self._render_card(r)

        self.status_bar_lbl.configure(
            text=f"{version.display()} | {len(results)} checks | "
                 f"Last: {self.engine.last_scan_time or getattr(self, '_old_time', '') or '—'}"
        )
        if not getattr(self, "_first_scan", False):
            self._update_ack_all(results)

    def _render_group_header(self, group, expanded, foldable=True):
        """One line per status group: fold arrow, the status badge and how many checks it holds. Click, Enter or Space folds it."""
        bg = COLORS["bg_toolbar"]
        row = tk.Frame(self.cards_frame, bg=bg, padx=16, pady=5, highlightthickness=1, highlightbackground=bg,
                       highlightcolor=ACCENT)
        row.pack(fill="x")
        arrow = tk.Label(row, text=("▾" if expanded else "▸") if foldable else " ", font=FONT_LABEL, fg=COLORS["text_muted"],
                         bg=bg, width=2)
        arrow.pack(side="left")
        fill, border, text = badge_colors(group.status)
        if foldable:        # a clickable group is a raised button (3-D edge, hover, pressed); a lone group is a flat badge
            badge = GroupButton(row, group.status, lambda s=group.status: self._toggle_group(s), bg=fill, fg=text, border=border,
                                highlight=shade(border, 1.3), font=FONT_BADGE, height=22, padx=10, min_width=56)
        else:
            badge = RoundBadge(row, group.status, bg=fill, fg=text, border=border, font=FONT_BADGE, height=22, padx=10, min_width=56)
        badge.pack(side="left")
        word = "check" if group.count == 1 else "checks"
        count = tk.Label(row, text=f"{group.count} {word}", font=FONT_LABEL, fg=COLORS["text_muted"], bg=bg)
        count.pack(side="left", padx=(10, 0))
        if foldable:
            for w in (row, arrow, count):
                w.configure(cursor="hand2")
                w.bind("<Button-1>", lambda e, s=group.status: self._toggle_group(s))
            row.configure(takefocus=1)
            for key in ("<Return>", "<space>"):
                row.bind(key, lambda e, s=group.status: self._toggle_group(s))
        tk.Frame(self.cards_frame, bg=COLORS["divider"], height=1).pack(fill="x")

    def _render_card(self, result: CheckResult):
        """One alert row: full width, no outer gap, a 1px divider under it, no coloured stripe."""
        fill, border, text = badge_colors(result.status)

        card = tk.Frame(self.cards_frame, bg=BG_ROW)
        card.pack(fill="x")

        body = tk.Frame(card, bg=BG_ROW, padx=16, pady=6)
        body.pack(fill="x", padx=(GROUP_INDENT, 0))     # rows sit under their group header's badge, not at the window edge

        # Header row
        hdr = tk.Frame(body, bg=BG_ROW)
        hdr.pack(fill="x")

        # Status badge: dark tinted fill, 1px coloured border, coloured text. Flat, so it does not invite a click.
        RoundBadge(hdr, result.status, bg=fill, fg=text, border=border, font=FONT_BADGE, height=22, padx=10,
                   min_width=56).pack(side="left")

        # Check ID
        tk.Label(hdr, text=result.check_id.replace("_", " ").title(),
                 font=FONT_ROW, fg=COLORS["text_primary"], bg=BG_ROW).pack(side="left", padx=(10, 0))

        # Severity
        sev = result.severity
        tk.Label(hdr, text=f"[{sev}]", font=FONT_LABEL,
                 fg=severity_color(sev), bg=BG_ROW).pack(side="right")

        # Message
        msg_lbl = tk.Label(body, text=result.message, font=FONT_BODY,
                           fg=COLORS["text_body"], bg=BG_ROW, anchor="w", wraplength=850,
                           justify="left")
        msg_lbl.pack(fill="x", pady=(2, 0))
        wrap_to_width(msg_lbl)

        review_button(self, body, result)
        tucked = quiet_action(self, result)
        if not tucked:
            action_button(self, body, result)
        if not self._render_acknowledge(body, result):
            self._render_history(body, result.check_id)

        # Expandable details: the link sits in the header row, right after the check name
        meaning = card_help.lines(HELP, result.check_id, result.status)
        if result.details or result.remediation or meaning or tucked:
            detail_frame = tk.Frame(body, bg=COLORS["bg_detail"])
            opened = self.__dict__.setdefault("_open_details", set())      # stays open when a scan redraws the list
            shown = [False]
            btn = link_button(hdr, "▼ Show details", BG_ROW)

            def toggle(df=detail_frame, b=btn, state=shown, check_id=result.check_id):
                state[0] = not state[0]
                (opened.add if state[0] else opened.discard)(check_id)
                if state[0]:
                    df.pack(fill="x", pady=(4, 0))
                    b.configure(text="▲ Hide details")
                else:
                    df.pack_forget()
                    b.configure(text="▼ Show details")

            btn.configure(command=toggle)
            if result.check_id in opened:
                toggle()
            btn.pack(side="left", padx=(8, 0))

            # Details list
            if result.details:
                lines = tk.Frame(detail_frame, bg=COLORS["bg_detail"])
                lines.pack(fill="x")
                first, rest = dashboard_view.split_details(result.details)
                for d in first:
                    detail_line(lines, d)
                if rest:
                    more = link_button(lines, f"Show all ({len(rest)} more)", COLORS["bg_detail"])

                    def show_all(button=more, parent=lines, hidden=rest):
                        button.destroy()
                        for d in hidden:
                            detail_line(parent, d)
                    more.configure(command=show_all)
                    more.pack(anchor="w", padx=(12, 0), pady=(2, 0))

            # Remediation
            if result.remediation:
                tk.Label(detail_frame, text="Remediation:",
                         font=FONT_HEAD, fg=ACCENT2, bg=COLORS["bg_detail"]).pack(anchor="w", pady=(6, 0))
                fix_lbl = tk.Label(detail_frame, text=result.remediation,
                                   font=FONT_LABEL, fg=STATUS_COLORS["PASS"], bg=COLORS["bg_detail"],
                                   anchor="w", justify="left", wraplength=820)
                fix_lbl.pack(fill="x")
                wrap_to_width(fix_lbl)
            help_lines(detail_frame, meaning)
            if tucked:
                action_button(self, detail_frame, result)

        # Copies everything the check said, also the lines that are not on the card
        copy = link_button(hdr, COPY_TEXT, BG_ROW)
        copy.configure(command=lambda b=copy, r=result: copy_card(b, r))
        copy.pack(side="left", padx=(8, 0))

        tk.Frame(self.cards_frame, bg=COLORS["divider"], height=1).pack(fill="x")   # thin line between rows
        self.check_cards[result.check_id] = card

    def _render_acknowledge(self, body, result) -> bool:
        """A check that waits for you (module has acknowledge()) shows one Acknowledge button instead of the Reviewed row."""
        module = self.engine.registry._checks.get(result.check_id)
        if not callable(getattr(module, "acknowledge", None)):
            return False
        if result.status == "WARN" and not getattr(self, "_first_scan", False):
            row = tk.Frame(body, bg=BG_ROW)
            row.pack(fill="x", pady=(2, 0))
            RoundButton(row, "Acknowledge", lambda: self._acknowledge(result.check_id, module),
                        bg=COLORS["reviewed_bg"], fg=COLORS["reviewed_fg"], font=FONT_LABEL, height=24, padx=12,
                        highlight=shade(COLORS["reviewed_bg"], 1.25)).pack(side="right", anchor="n", padx=(8, 0))
        return True

    def _open_review(self, check_id, module):
        """The check and accept window. One at a time; closing it scans again when something was accepted."""
        old = getattr(self, "_review_window", None)
        if old is not None and old.win.winfo_exists():
            old.win.lift()
            return
        name = check_id.replace("_", " ").title()
        try:
            items = module.review_items(self.config)
        except review.ReviewError as exc:
            messagebox.showinfo(name, str(exc), parent=self.root)
            return
        if not items:
            messagebox.showinfo(name, "There is nothing to accept here. The card says what to do.", parent=self.root)
            return

        def closed(accepted):
            if accepted:
                self.engine.run_now(changed=True)
        refuse = getattr(module, "review_refuse", None)
        self._review_window = ReviewWindow(self.root, name, items, lambda item, reason: module.review_accept(self.config, item, reason), self.logger, closed,
                                    refuse and (lambda item, reason: refuse(self.config, item, reason)), getattr(module, "WORDS", None))

    # ---- everything that waits for the owner's signature, from every check (to_sign.py)

    def _sources(self, but=""):
        return {i: m for i, m in self.engine.registry._checks.items() if i != but}

    def open_sign_window(self, first=""):
        """One window at a time. `first`: the check whose lines stand at the top. After a signature the cards are scanned again."""
        old = getattr(self, "_sign_window", None)
        if old is not None and old.win.winfo_exists():
            old.win.lift()
            old.look_again(first)
            return

        def closed(changed):
            if changed:
                self.engine.run_now(changed=True)
                self.evidence_tab.refresh()
        self._sign_window = SignWindow(self.root, self._sources(), self.config, self.logger, closed, style_scrollbar(ttk.Style()), first)

    # ---- something a check does only when the owner presses its button (module.ACTION; ACTION_QUESTION or action_choices; action)

    def _run_action(self, check_id, module):
        """Ask, run it on its own thread, and tell the result. The window's thread looks whether it is ready, so the other thread never touches the window."""
        if check_id in self._actions:
            return
        if not hasattr(module, "action"):                             # its button signs something: that is the window for all signatures
            self.open_sign_window(check_id)
            return
        name = check_id.replace("_", " ").title()
        call = module.action
        if callable(getattr(module, "action_choices", None)):         # one question for each thing it would do
            choices = module.action_choices(self.config)
            if not choices:
                messagebox.showinfo(name, "There is nothing here that can be asked.", parent=self.root)
                return
            chosen = [key for key, question in choices if messagebox.askyesno(name, question, parent=self.root)]
            if not chosen:
                return
            call = lambda config: module.action(config, chosen)       # noqa: E731
        elif not messagebox.askokcancel(name, module.action_question() if hasattr(module, "action_question") else module.ACTION_QUESTION, parent=self.root):
            return
        self.logger.info(f"{name}: started by you: {next(label for label, state in action_steps(module) if state == 'now')}")
        box = self._actions[check_id] = {}

        def work():
            try:
                box["ok"], box["lines"] = call(self.config)
            except Exception as exc:                              # shown and logged below, on the window's thread
                box["lines"], box["ok"] = [f"It stopped with {type(exc).__name__}."], False
            box["ready"] = True
        threading.Thread(target=work, daemon=True).start()
        self._render_cards(self._results())
        self._wait_for_action(check_id, name, box)

    def _wait_for_action(self, check_id, name, box):
        if not box.get("ready"):
            self.root.after(500, lambda: self._wait_for_action(check_id, name, box))
            return
        self._actions.pop(check_id, None)
        (self.logger.info if box["ok"] else self.logger.warning)(f"{name}: " + (box["lines"][-1] if box["lines"] else "done"))
        self._render_cards(self._results())
        self.engine.run_now(changed=True)                             # before the message: the card must not wait for a click on OK
        (messagebox.showinfo if box["ok"] else messagebox.showwarning)(name, "\n".join(box["lines"][-12:]), parent=self.root)

    def _acknowledge(self, check_id, module):
        try:
            cleared = module.acknowledge(self.config)
        except OSError as e:
            self.logger.error(f"Acknowledge not saved for {check_id}: {e}")
            return
        for line in cleared:
            self.logger.info(f"Acknowledged {check_id}: {line}")
        if self.engine.history:
            try:
                self.engine.history.review(check_id)
            except OSError as e:
                self.logger.error(f"Findings history not saved: {e}")
        self.engine.run_now(changed=True)          # re-check at once so the card turns green

    def _update_ack_all(self, results):
        """Show how many checks the button would clear; disabled when nothing is waiting, or only a FAIL or ERROR that is still there."""
        todo = ack_all.plan(results, self.engine.registry._checks, self.engine.history)
        if todo:
            self.ack_all_btn.configure(text=f"Ack-All ({len(todo)})", state="normal")
        else:
            self.ack_all_btn.configure(text="Ack-All", state="disabled")

    def _acknowledge_all(self):
        modules = self.engine.registry._checks
        todo = ack_all.plan(self.engine.last_results, modules, self.engine.history)
        if not todo:
            self.logger.info("Acknowledge all: nothing is waiting")
            return
        if not messagebox.askyesno(
                "Acknowledge All",
                f"Mark all of these as seen?\n\n{ack_all.describe(todo)}\n\n"
                "A FAIL or ERROR that is still there is never included. An accepted risk is only marked as seen.",
                parent=self.root):
            self.logger.info("Acknowledge all: cancelled")
            return
        done, failed = ack_all.apply(todo, modules, self.config, self.engine.history, self.logger)
        if failed:
            messagebox.showwarning("Acknowledge All",
                                   "Not saved for: " + ", ".join(ack_all.title(c) for c in failed) +
                                   "\nSee the Live Log tab.", parent=self.root)
        if any(todo[c]["ack"] for c in done):
            self.engine.run_now(changed=True)      # re-check at once so those cards turn green
        else:
            self._render_cards(self._results())
            self._update_tray(self.engine.overall_status)

    def _render_history(self, body, check_id):
        history = self.engine.history
        rows = history.unreviewed(check_id) if history else []
        if not rows:
            return
        row = tk.Frame(body, bg=BG_ROW)
        row.pack(fill="x", pady=(2, 0))
        RoundButton(row, "Reviewed", lambda: self._review(check_id), bg=COLORS["reviewed_bg"],
                    fg=COLORS["reviewed_fg"], font=FONT_LABEL, height=24, padx=12,
                    highlight=shade(COLORS["reviewed_bg"], 1.25)).pack(side="right", anchor="n", padx=(8, 0))
        lbl = tk.Label(row, text=summary(rows), font=FONT_LABEL, fg=badge_colors("WARN")[2], bg=BG_ROW, anchor="w",
                       justify="left", wraplength=760)
        lbl.pack(side="left", fill="x", expand=True)
        wrap_to_width(lbl)

    def _review(self, check_id):
        try:
            self.engine.history.review(check_id)
        except OSError as e:
            self.logger.error(f"Findings history not saved: {e}")
            return
        self.logger.info(f"Findings history reviewed: {check_id}")
        self._render_cards(self._results())
        self._update_tray(self.engine.overall_status)

    def _update_tray(self, status):
        count = len(self.engine.history.unreviewed()) if self.engine.history else 0
        self.tray.update(status, count)

    # ─── Callbacks ────────────────────────────────────────────────────────────

    def _on_scan_progress(self, results: list, total: int):
        """During the first scan: show the cards that are ready. The status badge and the tray icon wait for the whole scan."""
        def _update():
            if not self._first_scan:
                return                               # the full result was drawn meanwhile
            if self._old:                            # the last results stay until the scan is complete
                self.tab_bar.set_right_text(f"Results of {self._old_time}. Scanning: {len(results)} of {total}")
                return
            top = self._dash_canvas.yview()[0] * self.cards_frame.winfo_height()
            self._render_cards(results)
            self.dash_summary.configure(text=f"First scan: {len(results)} of {total} checks done")
            self.root.update_idletasks()
            self._dash_canvas.yview_moveto(top / max(1, self.cards_frame.winfo_reqheight()))

        self.root.after(0, _update)

    def _show_status(self, status):
        fill, border, text = badge_colors(status)
        self.status_badge.configure(text=status, bg=fill, fg=text, border=border)

    def _on_scan_complete(self, results: list):
        status = self.engine.overall_status
        try:
            last_state.save(LAST_STATE, results, self.engine.last_scan_time or "")
        except OSError as e:
            self.logger.error(f"The results were not saved for the next start: {type(e).__name__}")

        def _update():
            self._first_scan, self._old = False, []
            self._render_cards(results)
            self._show_status(status)
            self.tab_bar.set_right_text(f"Last scan: {self.engine.last_scan_time}")
            self._update_tray(status)
            self._show_on_demand()
            self.tray.refresh_menu()

        self.root.after(0, _update)

    def _save_config_changes(self):
        changed = []
        for check_id, var in self._check_vars.items():
            if check_id in self.config["checks"]:
                old, new = bool(self.config["checks"][check_id].get("enabled", True)), bool(var.get())
                changed += [f"{check_id}: {'on' if old else 'off'} -> {'on' if new else 'off'}"] if old != new else []
                self.config["checks"][check_id]["enabled"] = var.get()
        if self.config.get("scan_interval_seconds") != self._interval_var.get():
            changed.append(f"scan_interval_seconds: {self.config.get('scan_interval_seconds')} -> {self._interval_var.get()}")
        self.config["scan_interval_seconds"] = self._interval_var.get()
        self.engine.interval = self._interval_var.get()
        save_config(self.config, CONFIG_PATH)
        for line in changed:
            self.logger.info(f"setting: {line}")
        self.logger.info("Config saved" if changed else "Config saved: nothing was different")

    def _reload_checks(self):
        self.registry.reload()
        self.logger.info(f"Checks reloaded: {len(self.registry.check_ids)} loaded")
        messagebox.showinfo("Reloaded",
                            f"Checks reloaded.\n{len(self.registry.check_ids)} checks active.")

    def _clear_log(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    def _open_log_file(self):
        log_file = LOG_DIR / "everydayai-shield.log"
        if log_file.exists():
            os.startfile(str(log_file))
        else:
            messagebox.showinfo("Log File", "No log file found yet.")

    def run_scan_now(self):
        self.engine.run_now()

    def show_window(self):
        self.root.after(0, lambda: (self.root.deiconify(), self.root.lift()))

    def _hide_window(self):
        if TRAY_AVAILABLE:
            self.root.withdraw()
        else:
            self.quit_app()

    def show_about(self):
        """Tray item: open the About box on the window's own thread."""
        self.root.after(0, self._show_about)

    def open_readme(self):
        """Help > Open README: the README in the program folder, in the program Windows uses for .md files."""
        readme = BASE_DIR / "README.md"
        if readme.exists():
            os.startfile(str(readme))
        else:
            self.logger.warning("Help: README.md was not found in the program folder")

    def _show_about(self, event=None):
        """About box: product, version, source version (git commit), author, where help is. One box at a time."""
        win = getattr(self, "_about_win", None)
        try:
            if win is not None and win.winfo_exists():
                win.deiconify()
                win.lift()
                win.focus_force()
                return
        except tk.TclError:
            pass
        rows = about.about_rows(version, build_info.source_version(BASE_DIR))
        win = self._about_win = tk.Toplevel(self.root)
        win.title(f"About {version.APP_NAME}")
        win.configure(bg=BG_MAIN)
        win.resizable(False, False)
        try:
            win.iconbitmap(str(ICON_ICO))
        except tk.TclError:
            pass  # icon file missing: keep the default Tk icon
        body = tk.Frame(win, bg=BG_MAIN, padx=28, pady=22)
        body.pack(fill="both", expand=True)
        tk.Label(body, text=version.APP_NAME, font=FONT_TITLE, fg="#fff", bg=BG_MAIN).pack(anchor="w")
        tk.Label(body, text=f"{about.TAGLINE}  v{version.__version__}", font=FONT_LABEL,
                 fg=COLORS["text_muted"], bg=BG_MAIN).pack(anchor="w", pady=(0, 14))
        grid = tk.Frame(body, bg=BG_MAIN)
        grid.pack(anchor="w")
        for r, (label, value) in enumerate(rows):
            tk.Label(grid, text=label, font=FONT_LABEL, fg=COLORS["text_muted"], bg=BG_MAIN,
                     anchor="nw").grid(row=r, column=0, sticky="nw", padx=(0, 18), pady=3)
            tk.Label(grid, text=value, font=FONT_BODY, fg="#fff", bg=BG_MAIN, anchor="w", justify="left",
                     wraplength=420).grid(row=r, column=1, sticky="w", pady=3)
        note = tk.Label(body, text="", font=FONT_LABEL, fg=COLORS["text_muted"], bg=BG_MAIN)
        buttons = tk.Frame(body, bg=BG_MAIN)
        buttons.pack(anchor="w", pady=(16, 0))
        RoundButton(buttons, "Copy details", lambda: self._copy_about(rows, note), bg=ACCENT, fg="#fff",
                    font=FONT_HEAD, height=30, padx=18).pack(side="left")
        RoundButton(buttons, "Close", win.destroy, bg=NEUTRAL_BTN, fg="#fff",
                    font=FONT_HEAD, height=30, padx=18).pack(side="left", padx=(8, 0))
        note.pack(anchor="w", pady=(8, 0))
        win.bind("<Escape>", lambda e: win.destroy())
        win.protocol("WM_DELETE_WINDOW", win.destroy)
        self._center_on_root(win)
        win.focus_force()

    def _copy_about(self, rows, note):
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(about.as_text(rows))
            note.configure(text="Copied to the clipboard.")
        except tk.TclError:
            note.configure(text="Could not copy to the clipboard.")

    def _center_on_root(self, win):
        """Centre a dialog over the main window, or on the screen while the main window is hidden in the tray."""
        try:
            win.update_idletasks()
            w, h = win.winfo_reqwidth(), win.winfo_reqheight()
            if self.root.winfo_viewable():
                x = self.root.winfo_rootx() + (self.root.winfo_width() - w) // 2
                y = self.root.winfo_rooty() + (self.root.winfo_height() - h) // 2
            else:
                x, y = (win.winfo_screenwidth() - w) // 2, (win.winfo_screenheight() - h) // 2
            win.geometry(f"+{max(0, x)}+{max(0, y)}")
        except tk.TclError:
            pass

    def on_demand_enabled(self) -> bool:
        """The tray tick for eShield On-Demand: the download guard is on and its on-demand scan is not off."""
        return on_demand_setting.is_on(self.config)

    def _defender_mode(self) -> str:
        """What Windows last told the download_gates check about Defender, or "". Nothing is asked again."""
        ask = getattr(self.registry._checks.get("download_gates"), "defender_mode", None)
        return ask() if ask else ""

    def on_demand_text(self) -> str:
        """The tray label; it says "paused" while the scan is on but Defender is not the active antivirus."""
        return on_demand_setting.menu_text(self.config, self._defender_mode())

    def _show_on_demand(self):
        """Bring the switch inside the download guard's row up to date (the row may be folded away or filtered out)."""
        box = getattr(self, "_od_box", None)
        if box is None or not box.winfo_exists():
            return
        state = on_demand_setting.state(self.config, self._defender_mode())
        self._od_var.set(on_demand_setting.wanted(self.config))
        box.configure(state="disabled" if not self.config["checks"][on_demand_setting.CHECK_ID].get("enabled", False) else "normal")
        self._od_note.configure(text=on_demand_setting.STATUS[state])
        guard = self._check_vars[on_demand_setting.CHECK_ID].get()              # the tray can switch the guard on as well
        self._cfg_names[on_demand_setting.CHECK_ID].configure(fg="#fff" if guard else COLORS["text_muted"])

    def toggle_on_demand(self):
        """Tray item. The tray has its own thread, so the window's part runs in the window's thread."""
        self.root.after(0, lambda: self._set_on_demand(not self.on_demand_enabled(), "tray"))

    def _set_on_demand(self, turn_on, where):
        """Switch the Defender scan of downloads on or off (one setting for the tray and the Configure tab), save it and log every change."""
        changes = on_demand_setting.set_on(self.config, turn_on)
        for name, (old, new) in changes.items():
            self.logger.info(f"setting: {name}: {old} -> {new}")
        try:
            save_config(self.config, CONFIG_PATH)
        except OSError as exc:
            self.logger.error(f"eShield On-Demand: could not save config.json ({type(exc).__name__}); the change lasts until restart")
        self.logger.info(f"eShield On-Demand switched {'on' if turn_on else 'off'} from the {where}")
        var = getattr(self, "_check_vars", {}).get(on_demand_setting.CHECK_ID)
        if var is not None:                                  # keep the Configure tab's Enabled box in step
            var.set(bool(self.config["checks"][on_demand_setting.CHECK_ID].get("enabled", False)))
            if hasattr(self, "_cfg_summary"):
                self._refresh_config_counts()
        self._show_on_demand()
        self.tray.refresh_menu()

    def restart_app(self):
        """Tray item: start a helper that waits for this copy to end and launches a new one, then quit. Stays running if the helper cannot start."""
        if getattr(self, "_restarting", False):
            return
        if getattr(sys, "frozen", False):
            self.logger.warning("Restart from the tray is not available in a packaged build yet; use Quit and start it again")
            return
        self._restarting = True
        command = restart.app_command(sys.executable, str(Path(__file__).resolve()), sys.argv[1:])
        if not restart.spawn_restart(os.getpid(), command, str(LOG_DIR / "restart.log"), str(BASE_DIR)):
            self._restarting = False
            self.logger.error("Restart: the helper could not be started; EverydayAI-Shield keeps running")
            return
        self.logger.info("Restart requested from the tray: the helper starts a new copy after this one has ended")
        self.quit_app()

    def quit_app(self):
        self.engine.stop()
        self._use_watch.stop()
        self.logger.info(f"End: process {os.getpid()} was closed by you")
        if TRAY_AVAILABLE and self.tray.icon:
            self.tray.icon.stop()
        self.root.quit()
        self.root.destroy()

    def run(self):
        self._poll_log()
        self._look_for_questions()
        gui_gc.sweep(self.root)
        self.root.mainloop()


# ─── Entry Point ──────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import single_instance
    if not single_instance.acquire():
        app_log.note(LOG_DIR, "WARNING", f"A second start was refused: EverydayAI-Shield runs already (process {os.getpid()} ended)")
        single_instance.notify_already_running()
        sys.exit(0)
    own_files.start(BASE_DIR / "history" / "own_files.json", (CONFIG_PATH, config_layers.local_path_for(CONFIG_PATH)))       # before anything is read from them
    app = EverydayAIShieldApp(app_log.debug_minutes(sys.argv[1:]))
    start_errors.done()
    app.run()