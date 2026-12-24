"""The real window with real threads: it starts, scans, logs from every side at once, and never freezes. Runs in its own process, so a freeze ends the
test after some seconds instead of hanging the whole run."""
import logging
import subprocess
import sys
import threading
from pathlib import Path

import pytest

import gui_log

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = r'''
import faulthandler, importlib.util, sys, tempfile, time
from pathlib import Path
faulthandler.dump_traceback_later(25, exit=True)
root = Path(sys.argv[1]); sys.path.insert(0, str(root)); tmp = Path(tempfile.mkdtemp())
import tkinter as tk
try:
    tk.Tk().destroy()
except tk.TclError:
    print("NO DISPLAY"); sys.exit(0)
import approvals
approvals.default_folder = lambda env=None: tmp / "approvals"
spec = importlib.util.spec_from_file_location("shield_start", sys.argv[2]); shield = importlib.util.module_from_spec(spec); spec.loader.exec_module(shield)
from engine import CheckResult
log = shield.setup_logger(tmp / "logs"); shield.setup_logger = lambda *a, **k: log
class Registry:
    _checks = {}; check_ids = []
    def __init__(self, *a): pass
    def run_all(self, on_result=None):
        out = []
        for n in range(40):
            for _ in range(25): log.info("from the scan")
            out.append(CheckResult(f"check_{n}", "WARN", "LOW", "m", ["d"]))
            if on_result: on_result(list(out), 40)
            time.sleep(0.02)
        return out
class Tray:
    def __init__(self, app): pass
    def start(self): pass
    def update(self, *a): pass
    def refresh_menu(self): pass
shield.CheckRegistry, shield.TrayIcon = Registry, Tray
shield.load_config = lambda p: {"scan_interval_seconds": 600, "checks": {}, "dashboard_view": {"collapsed": []}}
shield.History = lambda p, real=shield.History: real(tmp / "history.csv"); shield.CONFIG_PATH = tmp / "config.json"; shield.LAST_STATE = tmp / "last_results.json"
app = shield.EverydayAIShieldApp(); app.root.attributes("-alpha", 0.0); app.root.withdraw()
ticks = [0]
def busy():
    ticks[0] += 1
    for _ in range(20): log.info("from the window")
    if len(app.check_cards) == 40 and ticks[0] > 100:
        app.root.after(500, app.root.quit)
    else:
        app.root.after(5, busy)
app.root.after(1, busy)
app.run()
text = app.log_box.get("1.0", "end")
print("DONE", len(app.check_cards), "from the scan" in text, "from the window" in text)
'''


def start(app_file=ROOT / "everydayai-shield.py"):
    done = subprocess.run([sys.executable, "-B", "-c", SCRIPT, str(ROOT), str(app_file)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, cwd=ROOT)
    if "NO DISPLAY" in done.stdout or "No module named 'tkinter'" in done.stderr or "No module named '_tkinter'" in done.stderr:
        pytest.skip("no display available")
    return done


def test_the_real_window_starts_and_does_not_freeze():
    done = start()
    assert "DONE 40 True True" in done.stdout, done.stdout[-300:] + "\n".join(x for x in done.stderr.splitlines() if "from the" not in x)[-2500:]


# ---- the queue

def handler(size=10):
    h = gui_log.QueueLogHandler(size)
    h.setFormatter(logging.Formatter("%(message)s"))
    return h


def record(text, level=logging.INFO, args=()):
    return logging.LogRecord("x", level, "f", 1, text, args, None)


def test_lines_come_out_in_order_and_in_portions():
    h = handler()
    for n in range(5):
        h.handle(record(f"l{n}", logging.WARNING if n == 4 else logging.INFO))
    assert h.fetch(2) == [("l0", "INFO"), ("l1", "INFO")] and h.fetch() == [("l2", "INFO"), ("l3", "INFO"), ("l4", "WARNING")] and h.fetch() == []


def test_a_full_queue_and_a_bad_line_never_stop_the_program(monkeypatch):
    h = handler(2)
    for n in range(5):
        h.handle(record(f"l{n}"))
    assert [t for t, _l in h.fetch()] == ["l0", "l1"]
    monkeypatch.setattr(logging, "raiseExceptions", False)
    h.handle(record("%d", args=("x",)))
    assert h.fetch() == []


def test_many_threads_can_log_at_once():
    h, log = handler(5000), logging.getLogger("test-gui-log")
    log.setLevel(logging.INFO)
    log.propagate = False
    log.addHandler(h)
    threads = [threading.Thread(target=lambda: [log.info("x") for _ in range(200)]) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    log.removeHandler(h)
    assert len(h.fetch(9999)) == 1000


def test_the_handler_never_touches_the_window():
    code = (ROOT / "gui_log.py").read_text(encoding="utf-8")
    assert "tkinter" not in code and ".after(" not in code
