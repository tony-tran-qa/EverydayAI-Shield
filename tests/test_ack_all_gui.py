"""Dashboard: 'Show details' sits in the header row next to the check name, and the Acknowledge all button follows the count."""
import importlib.util
import logging
import types
from pathlib import Path

import pytest

import ack_all
from engine import CheckResult

tk = pytest.importorskip("tkinter")
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def shield():
    spec = importlib.util.spec_from_file_location("shield_gui_ackall", ROOT / "everydayai-shield.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def root():
    try:
        r = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"no display available: {exc}")
    r.attributes("-alpha", 0.0)
    r.geometry("+0+0")
    yield r
    r.destroy()


def fake_app(shield, root, modules=None, history=None):
    app = types.SimpleNamespace(
        root=root, run_scan_now=lambda: None, _acknowledge_all=lambda: None,
        cards_frame=tk.Frame(root), check_cards={},
        engine=types.SimpleNamespace(registry=types.SimpleNamespace(_checks=modules or {}), history=history),
        dash_frame=tk.Frame(root), config={}, logger=logging.getLogger("test-ack-all-gui"))
    cls = shield.EverydayAIShieldApp
    for name in ("_render_acknowledge", "_render_history", "_update_ack_all", "_scroll_router", "_build_view_bar",
                 "_rebuild_filter_menu", "_on_dash_filter"):
        setattr(app, name, types.MethodType(getattr(cls, name), app))
    cls._build_header(app)          # Ack-All lives in the header since d62b623, so the real header is built too
    cls._build_dashboard_tab(app)
    return app


def header_of(card):
    body = card.winfo_children()[0]
    return body.winfo_children()[0]


def test_show_details_is_in_the_header_after_the_name(shield, root):
    app = fake_app(shield, root)
    result = CheckResult("claude_desktop_update", "PASS", "MEDIUM", "no update waiting", ["detail line"])
    shield.EverydayAIShieldApp._render_card(app, result)
    hdr = header_of(app.check_cards["claude_desktop_update"])
    def texts(side):
        # pack_slaves() lists widgets in the order they were packed, not left to right, so the two sides are told apart
        return [w.cget("text").strip() for w in hdr.pack_slaves()
                if w.pack_info()["side"] == side and w.winfo_class() in ("Label", "Button", "Canvas")]
    assert texts("left") == ["PASS", "Claude Desktop Update", "\u25bc Show details", "Copy details"]   # link right after the name
    assert texts("right") == ["[MEDIUM]"]                                               # severity at the far right


def test_show_details_toggles_text_and_detail_rows(shield, root):
    app = fake_app(shield, root)
    result = CheckResult("net", "WARN", "HIGH", "msg", ["detail line"], remediation="fix it")
    shield.EverydayAIShieldApp._render_card(app, result)
    card = app.check_cards["net"]
    btn = next(w for w in header_of(card).pack_slaves() if w.winfo_class() == "Button")
    body = card.winfo_children()[0]
    before = len(body.pack_slaves())
    btn.invoke()
    assert btn.cget("text") == "\u25b2 Hide details" and len(body.pack_slaves()) == before + 1
    btn.invoke()
    assert btn.cget("text") == "\u25bc Show details" and len(body.pack_slaves()) == before


def test_card_without_details_has_no_link(shield, root):
    app = fake_app(shield, root)
    shield.EverydayAIShieldApp._render_card(app, CheckResult("net", "PASS", "LOW", "ok"))
    buttons = [w for w in header_of(app.check_cards["net"]).pack_slaves() if w.winfo_class() == "Button"]
    assert [b.cget("text") for b in buttons] == ["Copy details"]


@pytest.mark.parametrize("width", [800, 1020])
def test_the_links_of_a_long_card_fit_and_every_line_can_be_shown(shield, root, width):
    app = fake_app(shield, root)
    app.dash_frame.pack(fill="both", expand=True)          # the cards sit in its scrolling list, so a card gets its full height
    result = CheckResult("a_check_with_a_rather_long_name", "WARN-RISK", "CRITICAL", "msg", [f"line {n} " + "word " * 60 for n in range(26)], remediation="fix it")
    shield.EverydayAIShieldApp._render_card(app, result)
    root.geometry(f"{width}x600+0+0")
    card = app.check_cards["a_check_with_a_rather_long_name"]
    hdr = header_of(card)
    links = [w for w in hdr.pack_slaves() if w.winfo_class() == "Button"]
    links[0].invoke()
    root.update()
    right = next(w for w in hdr.pack_slaves() if w.pack_info()["side"] == "right")
    assert hdr.winfo_width() > width - 100 and all(b.winfo_width() >= b.winfo_reqwidth() for b in links) and links[-1].winfo_rootx() + links[-1].winfo_width() <= right.winfo_rootx()

    def walk(w):
        for c in w.winfo_children():
            yield c
            yield from walk(c)
    lines = lambda: [w for w in walk(card) if w.winfo_class() == "Label" and w.cget("text").startswith("  line")]
    assert len(lines()) == 15
    next(w for w in walk(card) if w.winfo_class() == "Button" and w.cget("text") == "Show all (11 more)").invoke()
    root.update()
    assert len(lines()) == 26 and all(w.winfo_height() >= w.winfo_reqheight() for w in lines())


def test_ack_all_button_follows_the_waiting_count(shield, root):
    class Mod:
        def acknowledge(self, config):
            return []
    app = fake_app(shield, root, modules={"upd": Mod()})
    assert str(app.ack_all_btn.cget("state")) == "disabled"
    app._update_ack_all([CheckResult("upd", "WARN", "MEDIUM", "x")])
    assert str(app.ack_all_btn.cget("state")) == "normal"
    assert "(1)" in app.ack_all_btn.cget("text")
    app._update_ack_all([CheckResult("upd", "FAIL", "MEDIUM", "x")])
    assert str(app.ack_all_btn.cget("state")) == "disabled"


def test_row_is_full_width_flat_and_followed_by_a_divider(shield, root):
    """Rows stretch edge to edge: no outer gap, no coloured stripe, a 1px line between rows."""
    app = fake_app(shield, root)
    for name, status in (("net", "FAIL"), ("upd", "WARN")):
        shield.EverydayAIShieldApp._render_card(app, CheckResult(name, status, "HIGH", "msg"))
    kids = app.cards_frame.pack_slaves()
    assert len(kids) == 4                                     # row, divider, row, divider
    for row in kids[0::2]:
        info = row.pack_info()
        assert int(info["padx"]) == 0 and int(info["pady"]) == 0 and info["fill"] == "x"
        assert len(row.winfo_children()) == 1                 # only the body: no accent stripe
    for line in kids[1::2]:
        assert int(line.cget("height")) == 1 and not line.winfo_children()


def test_status_badge_in_a_row_is_tinted_with_a_border(shield, root):
    from gui_theme import badge_colors
    app = fake_app(shield, root)
    shield.EverydayAIShieldApp._render_card(app, CheckResult("net", "FAIL", "HIGH", "msg"))
    badge = header_of(app.check_cards["net"]).pack_slaves()[0]
    fill, border, text = badge_colors("FAIL")
    assert (badge.cget("bg"), badge.cget("border"), badge.cget("fg")) == (fill, border, text)
