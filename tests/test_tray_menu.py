"""The tray menu: the new rows, the eShield On-Demand tick and switch, and Restart (with the OS parts replaced)."""
import importlib.util
import types
from pathlib import Path

import pytest

pytest.importorskip("tkinter")
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def shield():
    spec = importlib.util.spec_from_file_location("shield_tray_menu", ROOT / "everydayai-shield.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Log:
    def __init__(self):
        self.lines = []
    def info(self, m): self.lines.append("INFO: " + m)
    def warning(self, m): self.lines.append("WARNING: " + m)
    def error(self, m): self.lines.append("ERROR: " + m)


def fake_app(shield, config, saves=None):
    cls = shield.EverydayAIShieldApp
    refreshed = []
    app = types.SimpleNamespace(config=config, logger=Log(), tray=types.SimpleNamespace(refresh_menu=lambda: refreshed.append(1)),
                                _check_vars={}, quit_calls=[], root=types.SimpleNamespace(after=lambda _ms, fn: fn()),
                                registry=types.SimpleNamespace(_checks={"download_gates": types.SimpleNamespace(defender_mode=lambda: app.mode)}), mode="")
    app.quit_app = lambda: app.quit_calls.append(1)
    for name in ("on_demand_enabled", "toggle_on_demand", "_set_on_demand", "_show_on_demand", "_defender_mode", "on_demand_text", "restart_app"):
        setattr(app, name, types.MethodType(getattr(cls, name), app))
    app.refreshed = refreshed
    return app


def test_the_menu_has_the_new_rows_in_order_with_separators(shield):
    tray = shield.TrayIcon(types.SimpleNamespace(on_demand_enabled=lambda: True, on_demand_text=lambda: "the scan"))
    spec = tray.menu_spec()
    assert [r[0](None) if callable(r[0]) else r[0] for r in spec] == ["Open Dashboard", "Run eShield Scan Now", None, "the scan", None, "Help", None, "Restart EverydayAI-Shield", "Quit EverydayAI-Shield"]
    help_rows = next(r[1] for r in spec if r[0] == "Help")
    assert [r[0] for r in help_rows] == ["About EverydayAI-Shield", "Open README"] and all(callable(r[1]) for r in help_rows)
    assert all(r[1] is None for r in spec if r[0] is None) and all(callable(r[1]) for r in spec if r[0] and r[0] != "Help")
    checked = [r for r in spec if r[2]]
    assert len(checked) == 1 and checked[0][0](None) == "the scan" and checked[0][2](None) is True


def test_every_menu_action_reaches_the_app(shield):
    calls = []
    app = types.SimpleNamespace(show_window=lambda: calls.append("open"), run_scan_now=lambda: calls.append("scan"),
                                toggle_on_demand=lambda: calls.append("toggle"), show_about=lambda: calls.append("about"), open_readme=lambda: calls.append("readme"), restart_app=lambda: calls.append("restart"),
                                quit_app=lambda: calls.append("quit"), on_demand_enabled=lambda: False)
    for _label, action, _c in [r for r in shield.TrayIcon(app).menu_spec() if r[0] and r[0] != "Help"]:
        action()
    for _label, action, _c in next(r[1] for r in shield.TrayIcon(app).menu_spec() if r[0] == "Help"):
        action()
    assert calls == ["open", "scan", "toggle", "restart", "quit", "about", "readme"]


def test_refresh_menu_never_raises(shield):
    t = shield.TrayIcon(None)
    t.refresh_menu()
    t.icon = types.SimpleNamespace(update_menu=lambda: (_ for _ in ()).throw(RuntimeError("gone")))
    t.refresh_menu()
    seen = []
    t.icon = types.SimpleNamespace(update_menu=lambda: seen.append(1))
    t.refresh_menu()
    assert seen == [1]


def test_switching_on_enables_the_guard_saves_the_file_logs_each_change_and_redraws(shield, monkeypatch):
    saved = []
    monkeypatch.setattr(shield, "save_config", lambda cfg, path: saved.append((cfg, path)))
    cfg = {"checks": {"download_guard": {"enabled": False, "on_demand_scan": "off", "severity": "HIGH"}}}
    app = fake_app(shield, cfg)
    var = types.SimpleNamespace(value=None, set=lambda v: setattr(var, "value", v))
    app._check_vars["download_guard"] = var
    assert app.on_demand_enabled() is False
    app.toggle_on_demand()
    assert app.on_demand_enabled() is True and var.value is True
    assert saved and saved[0][1] == shield.CONFIG_PATH and app.refreshed == [1]
    assert "INFO: setting: download_guard.enabled: False -> True" in app.logger.lines
    assert "INFO: setting: download_guard.on_demand_scan: off -> auto" in app.logger.lines
    assert "INFO: eShield On-Demand switched on from the tray" in app.logger.lines


def test_switching_off_turns_only_the_scan_off(shield, monkeypatch):
    monkeypatch.setattr(shield, "save_config", lambda cfg, path: None)
    cfg = {"checks": {"download_guard": {"enabled": True, "on_demand_scan": "auto"}}}
    app = fake_app(shield, cfg)
    app.toggle_on_demand()
    own = cfg["checks"]["download_guard"]
    assert own == {"enabled": True, "on_demand_scan": "off"} and app.on_demand_enabled() is False
    assert "INFO: eShield On-Demand switched off from the tray" in app.logger.lines


def test_a_config_file_that_cannot_be_saved_is_logged_and_the_change_still_applies_until_restart(shield, monkeypatch):
    def boom(cfg, path):
        raise PermissionError("denied")
    monkeypatch.setattr(shield, "save_config", boom)
    app = fake_app(shield, {"checks": {"download_guard": {"enabled": True, "on_demand_scan": "auto"}}})
    app.toggle_on_demand()
    assert app.on_demand_enabled() is False and any(l.startswith("ERROR: eShield On-Demand: could not save") for l in app.logger.lines)


def test_the_tray_label_says_paused_only_while_another_antivirus_is_active(shield):
    app = fake_app(shield, {"checks": {"download_guard": {"enabled": True, "on_demand_scan": "auto"}}})
    assert app.on_demand_text() == "Defender scan of downloads (eShield On-Demand)"
    app.mode = "Passive Mode"
    assert app.on_demand_text() == "Defender scan of downloads (eShield On-Demand): paused"
    app.registry._checks.clear()
    assert app.on_demand_text().endswith("(eShield On-Demand)")


def test_the_tray_switch_runs_in_the_windows_thread(shield, monkeypatch):
    monkeypatch.setattr(shield, "save_config", lambda cfg, path: None)
    app, waiting = fake_app(shield, {"checks": {"download_guard": {"enabled": True}}}), []
    app.root.after = lambda _ms, fn: waiting.append(fn)
    app.toggle_on_demand()
    assert app.on_demand_enabled() is True and len(waiting) == 1
    waiting[0]()
    assert app.on_demand_enabled() is False


def test_restart_starts_the_helper_with_the_same_python_script_and_arguments_then_quits(shield, monkeypatch):
    got = {}
    monkeypatch.setattr(shield.restart, "spawn_restart", lambda pid, command, log, cwd, **kw: got.update(pid=pid, command=command, log=log, cwd=cwd) or True)
    monkeypatch.setattr(shield.sys, "argv", ["x.py", "--debug", "5"])
    app = fake_app(shield, {})
    app.restart_app()
    assert got["command"][0] == shield.sys.executable and got["command"][1].endswith("everydayai-shield.py") and got["command"][2:] == ["--debug", "5"]
    assert got["pid"] == shield.os.getpid() and got["log"].endswith("restart.log") and got["cwd"] == str(shield.BASE_DIR)
    assert app.quit_calls == [1] and any("Restart requested" in l for l in app.logger.lines)
    app.restart_app()                                                     # a second click while restarting does nothing
    assert app.quit_calls == [1]


def test_restart_that_cannot_start_the_helper_keeps_the_program_running(shield, monkeypatch):
    monkeypatch.setattr(shield.restart, "spawn_restart", lambda *a, **k: False)
    app = fake_app(shield, {})
    app.restart_app()
    assert app.quit_calls == [] and any(l.startswith("ERROR: Restart") for l in app.logger.lines)
    monkeypatch.setattr(shield.restart, "spawn_restart", lambda *a, **k: True)
    app.restart_app()                                                     # the flag was cleared, so a later try works
    assert app.quit_calls == [1]


def test_restart_in_a_packaged_build_says_it_is_not_available(shield, monkeypatch):
    monkeypatch.setattr(shield.sys, "frozen", True, raising=False)
    app = fake_app(shield, {})
    app.restart_app()
    assert app.quit_calls == [] and any("not available in a packaged build" in l for l in app.logger.lines)


def test_help_menu_builds_as_a_real_pystray_submenu(shield):
    pystray = pytest.importorskip("pystray")
    app = types.SimpleNamespace(on_demand_enabled=lambda: False, on_demand_text=lambda: "the scan")
    shield.pystray = pystray
    items = shield.TrayIcon(app)._menu_items(shield.TrayIcon(app).menu_spec())
    texts = [i.text if i is not pystray.Menu.SEPARATOR else "-" for i in items]
    assert texts == ["Open Dashboard", "Run eShield Scan Now", "-", "the scan", "-", "Help", "-", "Restart EverydayAI-Shield", "Quit EverydayAI-Shield"]
    sub_items = list(items[texts.index("Help")].submenu.items)
    assert [i.text for i in sub_items] == ["About EverydayAI-Shield", "Open README"]
    assert items[0].default is True and items[texts.index("the scan")].checked is not None


def test_open_readme_opens_the_file_in_the_program_folder_or_logs_when_it_is_missing(shield, monkeypatch, tmp_path):
    opened = []
    monkeypatch.setattr(shield.os, "startfile", lambda p: opened.append(p), raising=False)
    app = types.SimpleNamespace(logger=Log())
    app.open_readme = types.MethodType(shield.EverydayAIShieldApp.open_readme, app)
    app.open_readme()
    assert opened == [str(shield.BASE_DIR / "README.md")]
    monkeypatch.setattr(shield, "BASE_DIR", tmp_path)
    app.open_readme()
    assert len(opened) == 1 and any("README.md was not found" in l for l in app.logger.lines)
