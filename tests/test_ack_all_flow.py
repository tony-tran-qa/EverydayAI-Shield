"""Acknowledge All end to end, without a display: the button follows what is waiting, a click asks, clears and re-checks,
and FAIL rows stay open. Uses the real app methods with the real ack_all and History; only the window is faked."""
import importlib.util
import logging
import types
from datetime import datetime
from pathlib import Path

import pytest

from engine import CheckResult
from history import History

pytest.importorskip("tkinter")
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def shield():
    spec = importlib.util.spec_from_file_location("shield_ack_flow", ROOT / "everydayai-shield.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Button:
    def __init__(self):
        self.text, self.state = "Ack-All", "disabled"

    def configure(self, **kw):
        self.text = kw.get("text", self.text)
        self.state = kw.get("state", self.state)


class Waiting:
    def __init__(self):
        self.calls = 0

    def acknowledge(self, config):
        self.calls += 1
        return ["cleared"]


def res(check_id, status):
    return CheckResult(check_id, status, "HIGH", "msg", ["detail"])


def make_app(shield, monkeypatch, tmp_path, results, modules, answer=True):
    history = History(tmp_path / "h.csv")
    history.record(results, datetime(2026, 1, 1, 10, 0))
    seen = types.SimpleNamespace(asked=0, run_now=0, rendered=0, tray=0)

    def ask(*a, **k):
        seen.asked += 1
        return answer

    monkeypatch.setattr(shield, "messagebox", types.SimpleNamespace(askyesno=ask, showwarning=lambda *a, **k: None))
    engine = types.SimpleNamespace(registry=types.SimpleNamespace(_checks=modules), history=history, last_results=results,
                                   overall_status="WARN", run_now=lambda changed=False: setattr(seen, "run_now", seen.run_now + 1))
    app = types.SimpleNamespace(ack_all_btn=Button(), engine=engine, _results=lambda: engine.last_results, config={}, root=object(),
                                logger=logging.getLogger("test-ack-flow"),
                                _render_cards=lambda r: setattr(seen, "rendered", seen.rendered + 1),
                                _update_tray=lambda s: setattr(seen, "tray", seen.tray + 1))
    for name in ("_update_ack_all", "_acknowledge_all"):
        setattr(app, name, types.MethodType(getattr(shield.EverydayAIShieldApp, name), app))
    return app, history, seen


def test_button_is_grey_when_nothing_waits_and_amber_with_a_count_when_something_does(shield, monkeypatch, tmp_path):
    results = [res("browser", "FAIL")]
    app, _h, _s = make_app(shield, monkeypatch, tmp_path, results, {})
    app._update_ack_all(results)
    assert (app.ack_all_btn.state, app.ack_all_btn.text) == ("disabled", "Ack-All")
    results = [res("net", "WARN"), res("upd", "WARN")]
    app, _h, _s = make_app(shield, monkeypatch, tmp_path, results, {"upd": Waiting()})
    app._update_ack_all(results)
    assert (app.ack_all_btn.state, app.ack_all_btn.text) == ("normal", "Ack-All (2)")


def test_click_asks_acknowledges_marks_warn_rows_reviewed_and_rechecks(shield, monkeypatch, tmp_path):
    upd = Waiting()
    results = [res("upd", "WARN"), res("net", "WARN"), res("ports", "FAIL")]
    app, history, seen = make_app(shield, monkeypatch, tmp_path, results, {"upd": upd})
    app._acknowledge_all()
    assert seen.asked == 1 and upd.calls == 1 and seen.run_now == 1
    open_rows = {(r["check_id"], r["status"]) for r in history.unreviewed()}
    assert open_rows == {("ports", "FAIL")}                  # the FAIL stays open


def test_cancel_changes_nothing(shield, monkeypatch, tmp_path):
    upd = Waiting()
    results = [res("upd", "WARN")]
    app, history, seen = make_app(shield, monkeypatch, tmp_path, results, {"upd": upd}, answer=False)
    app._acknowledge_all()
    assert seen.asked == 1 and upd.calls == 0 and seen.run_now == 0 and len(history.unreviewed()) == 1


def test_history_only_warnings_redraw_without_a_rescan(shield, monkeypatch, tmp_path):
    results = [res("net", "WARN")]
    app, history, seen = make_app(shield, monkeypatch, tmp_path, results, {})
    app._acknowledge_all()
    assert history.unreviewed() == [] and seen.run_now == 0 and seen.rendered == 1 and seen.tray == 1


def test_nothing_waiting_does_not_ask(shield, monkeypatch, tmp_path):
    results = [res("ports", "FAIL")]
    app, _h, seen = make_app(shield, monkeypatch, tmp_path, results, {})
    app._acknowledge_all()
    assert seen.asked == 0 and seen.run_now == 0
