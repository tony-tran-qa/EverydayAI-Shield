"""Colours of the EverydayAI-Shield form: header, tab bar, toolbar, alert rows and the status badges.

Pure data and two small look-up helpers, no GUI import, so it is tested without a display.
Tkinter has no real transparency, so the "translucent" badges use a dark fill that is already blended with the window colour."""

COLORS = {
    "bg_header": "#14111E",
    "bg_tab_bar": "#14111E",
    "bg_tab_inactive": "#1A1826",
    "bg_tab_active": "#1E1D2B",
    "tab_accent": "#7C6AEF",
    "bg_toolbar": "#1A1924",
    "bg_row": "#1E1D2B",
    "bg_detail": "#171623",          # the opened "Show details" area
    "divider": "#2C2B3D",
    "text_primary": "#E6E6F0",
    "text_body": "#C8C8D8",
    "text_muted": "#9A9AB0",
    "text_link": "#7A74E8",
    # [Scan Now]
    "scan_bg": "#6D5CE8",
    "scan_highlight": "#9C8FF7",
    # quiet bordered button (Acknowledge All) and the config-tab rows
    "btn_sec_bg": "#252436",
    "btn_sec_border": "#3E3D54",
    # Reviewed / Acknowledge buttons
    "reviewed_bg": "#E5A93B",
    "reviewed_fg": "#1A160D",
    "scroll_thumb": "#3B3B4D",
    "scroll_thumb_active": "#55556D",
}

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

# Ack-All: solid amber (the colour it had before the redesign) while it has something to clear. While nothing is waiting
# it stays a raised button, only muted: a dull amber face with the amber border, a light top edge and a darker lower edge,
# so it never looks like a flat text box.
ACK_ALL = {
    "face": "#eab308", "fg": "#000000", "highlight": "#f3cf5c",
    "disabled": {"face": "#5E4B1F", "fg": "#EBD18A", "edge": "#3A2E12", "border": "#B5842B", "highlight": "#8F7436"},
}

SEVERITY = {"LOW": "#5CE096", "MEDIUM": "#F2B949", "HIGH": "#F26D78", "CRITICAL": "#FF4D5E"}


def badge_colors(status):
    """(fill, border, text) for a status word; an unknown status gets the grey one."""
    return BADGE.get(str(status).strip().upper(), BADGE["UNKNOWN"])


def severity_color(severity):
    return SEVERITY.get(str(severity).strip().upper(), COLORS["text_muted"])
