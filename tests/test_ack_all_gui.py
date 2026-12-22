"""Dashboard: 'Show details' sits in the header row next to the check name, and the Acknowledge all button follows the count."""
import importlib.util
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
    except tk.TclError:
        pytest.skip("no display available")
    r.attributes("-alpha", 0.0)
    r.geometry("+0+0")
    yield r
    r.destroy()


def fake_app(shield, root, modules=None, history=None):
    app = types.SimpleNamespace(
        cards_frame=tk.Frame(root), check_cards={},
        engine=types.SimpleNamespace(registry=types.SimpleNamespace(_checks=modules or {}), history=history),
        dash_frame=tk.Frame(root))
    cls = shield.EverydayAIShieldApp
    for name in ("_render_acknowledge", "_render_history", "_update_ack_all"):
        setattr(app, name, types.MethodType(getattr(cls, name), app))
    cls._build_dashboard_tab(app)
    return app


def header_of(card):
    body = card.winfo_children()[1]
    return body.winfo_children()[0]


def test_show_details_is_in_the_header_after_the_name(shield, root):
    app = fake_app(shield, root)
    result = CheckResult("claude_desktop_update", "PASS", "MEDIUM", "no update waiting", ["detail line"])
    shield.EverydayAIShieldApp._render_card(app, result)
    hdr = header_of(app.check_cards["claude_desktop_update"])
    texts = [w.cget("text").strip() for w in hdr.pack_slaves() if w.winfo_class() in ("Label", "Button")]
    assert texts[:3] == ["PASS", "Claude Desktop Update", "\u25bc Show details"]


def test_show_details_toggles_text_and_detail_rows(shield, root):
    app = fake_app(shield, root)
    result = CheckResult("net", "WARN", "HIGH", "msg", ["detail line"], remediation="fix it")
    shield.EverydayAIShieldApp._render_card(app, result)
    card = app.check_cards["net"]
    btn = next(w for w in header_of(card).pack_slaves() if w.winfo_class() == "Button")
    body = card.winfo_children()[1]
    before = len(body.pack_slaves())
    btn.invoke()
    assert btn.cget("text") == "\u25b2 Hide details" and len(body.pack_slaves()) == before + 1
    btn.invoke()
    assert btn.cget("text") == "\u25bc Show details" and len(body.pack_slaves()) == before


def test_card_without_details_has_no_link(shield, root):
    app = fake_app(shield, root)
    shield.EverydayAIShieldApp._render_card(app, CheckResult("net", "PASS", "LOW", "ok"))
    buttons = [w for w in header_of(app.check_cards["net"]).pack_slaves() if w.winfo_class() == "Button"]
    assert buttons == []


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
