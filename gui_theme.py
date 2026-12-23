"""EverydayAI shared look: colours, fonts and sizes. ONE source of truth for every EverydayAI-<Product> window.

Pure data and small look-up helpers, no GUI import, so it is tested without a display.
Tkinter has no real transparency, so the "translucent" badges use a dark fill that is already blended with the window colour.

How to use it in an app:  copy this file (and gui_widgets.py, gui_forms.py, gui_style.py) next to the app's main file, then
`from gui_theme import COLORS, ...`. Never type a colour, font or pixel size in a tab file: add it here first, bump
UI_STYLE_VERSION, and note it in UI_STYLE_GUIDE.md. check_ui_drift.py compares an app's copy with this one.

Values were taken from the shipped EverydayAI-Handler and EverydayAI-Shield (Dec 2026) and the original design brief in
EverydayAI-Shield/design (form_prompt.txt, form_target_screenshot.jpg)."""

UI_STYLE_VERSION = "1.0.1"

COLORS = {
    # surfaces
    "bg_header": "#14111E",          # header, tab strip and status bar
    "bg_tab_inactive": "#1A1826",
    "bg_content": "#1E1D2B",         # pages, rows, selected tab
    "bg_toolbar": "#1A1924",         # intro banner, sub-header toolbar and table header
    "bg_detail": "#171623",          # log, result boxes and the opened "Show details" area
    "bg_input": "#252436",           # entry, drop-down and spin box fill
    "bg_select": "#2D2B45",          # selected table row
    # lines
    "divider": "#2C2B3D",            # 1px lines between rows, under the tab strip, above the status bar
    "input_border": "#3E3D54",
    "tab_accent": "#7C6AEF",         # THE brand purple: app title, accent cap on the selected tab, focus border
    # text
    "text_primary": "#E6E6F0",
    "text_body": "#C8C8D8",
    "text_muted": "#9A9AB0",
    "text_hint": "#8A8AA2",
    "text_link": "#7A74E8",
    # primary button (Apply, Start, Scan Now)
    "primary_bg": "#6D5CE8",
    "primary_highlight": "#9C8FF7",  # 1px lighter rim along the top edge
    # secondary button (Preview, Restore original, Help, Acknowledge All)
    "btn_sec_bg": "#252436",
    "btn_sec_border": "#3E3D54",
    # stop / destructive button
    "danger_bg": "#C2394A",
    "danger_highlight": "#E5737D",
    # "I have seen it" button (Reviewed): amber, dark text
    "reviewed_bg": "#E5A93B",
    "reviewed_fg": "#1A160D",
    "reviewed_highlight": "#ECBE6C",   # = shade(reviewed_bg, 1.25), the rim Shield draws on it
    "scroll_thumb": "#3B3B4D",
    "scroll_thumb_active": "#55556D",
}

# Names EverydayAI-Shield used before the merge. They point at the canonical colour, so old code keeps working.
LEGACY_KEYS = {
    "bg_row": "bg_content",
    "bg_tab_bar": "bg_header",
    "bg_tab_active": "bg_content",
    "scan_bg": "primary_bg",
    "scan_highlight": "primary_highlight",
}
for _old, _new in LEGACY_KEYS.items():
    COLORS[_old] = COLORS[_new]

# status -> (fill, 1px border, text)
BADGE = {
    "FAIL":         ("#2E1820", "#B83B48", "#F26D78"),
    "WARN":         ("#2E2518", "#B5842B", "#F2B949"),
    "PASS":         ("#182E22", "#2E8B57", "#5CE096"),
    "WARN-RISK":    ("#2E2118", "#B8622D", "#F2884D"),
    "ERROR":        ("#25182E", "#8A3BB8", "#C98AF2"),
    "SKIP":         ("#22222E", "#4B4B60", "#9A9AB0"),
    "UNKNOWN":      ("#22222E", "#4B4B60", "#9A9AB0"),
    "INITIALIZING": ("#22222E", "#4B4B60", "#9A9AB0"),
}

# colours for text that reports a state (gauge, log lines, changed values in a table)
STATE = {"ok": "#5CE096", "warn": "#F2B949", "fail": "#F26D78", "tool": "#3DE8C8"}

# deeper fills for a gauge / progress bar, so white text stays readable on the bar (the STATE colours are for text on dark)
GAUGE = {"ok": "#1F9D55", "warn": "#B7791F", "fail": "#C2394A"}

# severity labels in an alert row: [LOW] [MEDIUM] [HIGH] [CRITICAL]
SEVERITY = {"LOW": "#5CE096", "MEDIUM": "#F2B949", "HIGH": "#F26D78", "CRITICAL": "#FF4D5E"}

# Ack-All: solid amber while it has something to clear; muted but still raised while nothing is waiting.
ACK_ALL = {
    "face": "#eab308", "fg": "#000000", "highlight": "#f3cf5c",
    "disabled": {"face": "#5E4B1F", "fg": "#EBD18A", "edge": "#3A2E12", "border": "#B5842B", "highlight": "#8F7436"},
}

# ---- fonts: Segoe UI only (plus Consolas for code). Bold, not "Segoe UI Semibold", so it renders the same everywhere ----
FONT_APP_TITLE = ("Segoe UI", 14, "bold")      # EverydayAI-<Product> in the header, in the brand purple
FONT_PAGE = ("Segoe UI", 12, "bold")           # the name of a tool/page at the top of its page
FONT_SECTION = ("Segoe UI", 10, "bold")        # section headings and tab labels
FONT_ROW_TITLE = ("Segoe UI", 11, "bold")      # the title line of an alert row or card
FONT_BODY = ("Segoe UI", 9)                    # labels, inputs, table cells, subtitle
FONT_BTN = ("Segoe UI", 9, "bold")             # buttons and badges
FONT_BADGE_SMALL = ("Segoe UI", 8, "bold")     # badges inside a table row
FONT_SMALL = ("Segoe UI", 8)                   # sub-details, timestamps
FONT_MONO = ("Consolas", 9)

# ---- sizes, in pixels ----
FIELD_H = 28            # entry, drop-down, spin box and button face
HEADER_CONTROL_H = 26   # button, badge and drop-down in the header share this height
BADGE_H = 22            # badge inside a row or table
PAD = 16                # outer margin of every section; text inside an edge-to-edge section keeps this margin
GUTTER = 32             # between the two panels of a form
LABEL_COL = 145         # label column of a two-panel form
FORM_LABEL_COL = 190    # label column of a one-column form page
FORM_FIELD_W = 380      # width of a field on a one-column form page
ROW_PAD = 4             # vertical space above and below a form row
CONTROL_GAP = 8         # between neighbouring buttons / badges in a row
HEADER_PAD_Y = 12       # vertical padding of the header
HEADER_LOGO_SIZE = 32   # icon in front of the product name
STATUS_PAD_Y = 5        # vertical padding of the status line
TAB_BAR_H = 38          # tab strip height (TabBar default)
RADIUS = 8              # corner radius of every rounded widget
SHADOW = 3              # darker lower edge of a raised button

# ---- window and brand ----
WINDOW = {
    # (default size), (minimum size). A minimum must fit the widest header and form: raise it, never let a button fall off-screen.
    "monitor":     ((1020, 700), (800, 560)),     # EverydayAI-Shield: a list of status rows
    "tool_runner": ((1100, 830), (1100, 600)),    # EverydayAI-Handler: wide forms and tables
}

BRAND = {
    "family": "EverydayAI",
    "name": "EverydayAI-{product}",                          # e.g. EverydayAI-Shield
    "title": "EverydayAI-{product} \u2014 {descriptor}",     # window title; an em dash with a space on each side
    "icon_ico": "icon_img/EverydayAI-Shield.ico",            # one icon for the window, taskbar, header logo and tray (all apps)
    "header_picture": "icon_img/EverydayAI-{product}-tools.png",   # optional 32px picture in the header; a text glyph if missing
    "logo_red": "#D93848",                                   # the shield / mark fill
    "logo_red_outline": "#F26D78",
    "logo_letter": "E",                                      # white letter on the mark
}


def window_title(product, descriptor):
    """'EverydayAI-Shield \u2014 AI Security Monitor Tool'"""
    return BRAND["title"].format(product=product, descriptor=descriptor)


def badge_colors(status):
    """(fill, border, text) for a status word; an unknown status gets the grey one."""
    return BADGE.get(str(status).strip().upper(), BADGE["UNKNOWN"])


def severity_color(severity):
    return SEVERITY.get(str(severity).strip().upper(), COLORS["text_muted"])


def button_look(kind):
    """The colours of a button: 'primary', 'danger', 'reviewed' or 'secondary' (anything else)."""
    c = COLORS
    if kind == "primary":
        return {"bg": c["primary_bg"], "fg": "#ffffff", "highlight": c["primary_highlight"], "border": ""}
    if kind == "danger":
        return {"bg": c["danger_bg"], "fg": "#ffffff", "highlight": c["danger_highlight"], "border": ""}
    if kind == "reviewed":
        return {"bg": c["reviewed_bg"], "fg": c["reviewed_fg"], "highlight": c["reviewed_highlight"], "border": ""}
    return {"bg": c["btn_sec_bg"], "fg": c["text_primary"], "highlight": "", "border": c["btn_sec_border"]}
