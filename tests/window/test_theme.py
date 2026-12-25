"""Colours of the form: the status badges follow the design, every status has a badge, text stays readable."""
import re

import gui_theme as theme

STATUSES = ["PASS", "WARN", "WARN-RISK", "FAIL", "ERROR", "SKIP", "UNKNOWN", "INITIALIZING"]


def luminance(colour):
    channels = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a, b):
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_the_three_main_badges_use_the_design_colours():
    assert theme.badge_colors("FAIL") == ("#2E1820", "#B83B48", "#F26D78")
    assert theme.badge_colors("WARN") == ("#2E2518", "#B5842B", "#F2B949")
    assert theme.badge_colors("PASS") == ("#182E22", "#2E8B57", "#5CE096")


def test_every_status_has_a_badge_and_unknown_words_fall_back_to_grey():
    for status in STATUSES:
        assert status in theme.BADGE
    assert theme.badge_colors("something new") == theme.BADGE["UNKNOWN"] and theme.badge_colors(" fail ") == theme.BADGE["FAIL"]


def test_all_colours_are_valid_hex():
    values = list(theme.COLORS.values()) + list(theme.SEVERITY.values()) + [c for t in theme.BADGE.values() for c in t]
    assert all(re.fullmatch(r"#[0-9A-Fa-f]{6}", v) for v in values)


def test_badge_text_is_readable_on_its_fill():
    for status, (fill, _border, text) in theme.BADGE.items():
        assert contrast(fill, text) >= 4.5, (status, contrast(fill, text))


def test_severity_labels_are_readable_on_the_row_colour():
    row = theme.COLORS["bg_row"]
    for sev, colour in theme.SEVERITY.items():
        assert contrast(row, colour) >= 4.5, sev
    assert theme.severity_color("high") == theme.SEVERITY["HIGH"] and theme.severity_color("??") == theme.COLORS["text_muted"]


def test_selected_tab_takes_the_page_colour_so_they_read_as_one_piece():
    assert theme.COLORS["bg_tab_active"] == theme.COLORS["bg_row"]


def test_acknowledge_all_keeps_its_amber_and_stays_readable_when_greyed():
    look = theme.ACK_ALL
    assert look["face"].lower() == "#eab308"                       # the colour it had before the redesign
    assert contrast(look["face"], look["fg"]) >= 4.5
    off = look["disabled"]
    assert contrast(off["face"], off["fg"]) >= 3                   # dim, but still legible
    assert off["border"] == theme.BADGE["WARN"][1]                 # the WARN badge's amber border
    # it must still look like a button: a visible lower edge and top rim against the header colour
    bg = theme.COLORS["bg_header"]
    assert contrast(off["edge"], bg) >= 1.2 and contrast(off["highlight"], off["face"]) >= 1.3 and off["highlight"] != off["face"]
