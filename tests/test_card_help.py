"""The help under "Show details": every check has a block, the colours in it are the colours the check can give, and a bad file never stops the window."""
import re
from pathlib import Path

import card_help

ROOT = Path(__file__).resolve().parent.parent
HELPS = card_help.load()
CHECKS = {p.stem.removeprefix("check_"): p.read_text(encoding="utf-8") for p in (ROOT / "checks").glob("check_*.py")}


def test_every_check_has_help_and_no_block_is_left_over():
    assert set(HELPS) == set(CHECKS) and len(HELPS) > 25
    for name, block in HELPS.items():
        assert block["shows"] and block["green"], name


def test_a_colour_has_a_line_exactly_when_the_check_can_give_it():
    for name, source in CHECKS.items():
        code = source.split('"""', 2)[2]                                # without the text at the top
        for status, key in card_help.COLOURS:
            assert (f'"{status}"' in code) == (key in HELPS[name]), (name, status)


def test_a_button_in_the_help_is_the_button_on_the_card():
    for name, source in CHECKS.items():
        labels = re.findall(r'^(?:ACTION|REVIEW_ALWAYS) = "([^"]+)"', source, re.M)
        assert bool(labels) == ("button" in HELPS[name]), name
        assert all(label.rstrip(".") in HELPS[name]["button"] for label in labels), name


def test_a_text_names_only_buttons_that_the_card_has():
    for name, source in CHECKS.items():
        text = " ".join(HELPS[name].values())
        assert ("Acknowledge" in text) == ("def acknowledge(" in source), name
        if "Check and accept" in text:
            assert "def review_items(" in source, name


def test_the_texts_are_short_and_the_file_has_no_unknown_key():
    import tomllib
    for name, block in tomllib.loads(card_help.FILE.read_text(encoding="utf-8")).items():
        assert set(block) <= set(card_help.KEYS), name
        for key, text in block.items():
            assert 10 < len(text) <= 300 and text.endswith((".", "?")), (name, key, len(text))


def test_the_lines_come_in_order_and_mark_the_colour_of_now():
    rows = card_help.lines(HELPS, "mcp_tool_changes", "WARN")
    assert [(label, now) for label, _t, now in rows] == [("Looks at", False), ("PASS", False), ("WARN", True), ("FAIL", False), ("Button", False)]
    assert [r[0] for r in card_help.lines(HELPS, "mcp_injection_exposure", "FAIL") if r[2]] == ["FAIL"]
    assert [r[0] for r in card_help.lines(HELPS, "mcp_injection_exposure", "WARN-RISK")] == ["Looks at", "PASS", "WARN-RISK", "FAIL"]


def test_error_and_skip_have_the_same_text_for_every_check():
    for status in ("ERROR", "SKIP"):
        rows = card_help.lines(HELPS, "nmap_health", status)
        assert rows[-1] == (status, card_help.SAME_FOR_ALL[status], True) and sum(r[2] for r in rows) == 1
    assert "ERROR" not in [r[0] for r in card_help.lines(HELPS, "nmap_health", "PASS")]


def test_no_help_is_no_error(tmp_path):
    assert card_help.lines(HELPS, "a_check_of_my_own", "FAIL") == [] and card_help.lines({}, "nmap_health", "ERROR") == []
    assert card_help.lines({"x": {"green": "g"}}, "x", "PASS") == [("PASS", "g", True)]
    assert card_help.load(tmp_path / "none.toml") == {}
    bad = tmp_path / "bad.toml"
    bad.write_text("[x\n", encoding="utf-8")
    assert card_help.load(bad) == {}
    bad.write_bytes(b"\xff\xfe\x00")
    assert card_help.load(bad) == {}
    bad.write_text('loose = "text"\n[x]\nshows = "s"\nother = "o"\ngreen = ""\n', encoding="utf-8")
    assert card_help.load(bad) == {"x": {"shows": "s"}}
