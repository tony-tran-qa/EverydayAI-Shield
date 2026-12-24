"""Old window parts are cleaned up on the window's thread only. The freeze is tried for real, in its own process."""
import gc
import subprocess
import sys
from pathlib import Path

import pytest

import gui_gc

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = r'''
import faulthandler, gc, sys, threading, time
faulthandler.dump_traceback_later(20, exit=True)
sys.path.insert(0, sys.argv[1])
import tkinter as tk
import gui_gc
try:
    root = tk.Tk()
except tk.TclError:
    print("NO DISPLAY"); sys.exit(0)
root.withdraw()
if sys.argv[2] == "fixed":
    gui_gc.automatic_off(); gui_gc.sweep(root, 200)
lock, stop, made, freed = threading.Lock(), threading.Event(), [0], [0]
main = threading.get_ident()
class Part:
    def __init__(self):
        self.me, self.var = self, tk.StringVar(root)          # refers to itself, as a window with its callbacks does
        made[0] += 1
    def __del__(self):
        freed[0] += 1
        assert threading.get_ident() == main, "freed on the wrong thread"
def scan():                                                   # a scan: makes garbage while it holds a lock the window needs (the log's lock)
    while not stop.is_set():
        with lock:
            for _ in range(3000):
                a = []; a.append(a)
        time.sleep(0.001)
def window(n=0):
    for _ in range(5): Part()
    with lock: pass
    if n < 300: root.after(5, window, n + 1)
    else: stop.set(); root.after(600, root.quit)
threading.Thread(target=scan, daemon=True).start()
root.after(1, window)
root.mainloop()
print("DONE", made[0] >= 1500, freed[0] >= 1000)
'''


def run(mode):
    done = subprocess.run([sys.executable, "-B", "-c", SCRIPT, str(ROOT), mode], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    if "NO DISPLAY" in done.stdout or "No module named" in done.stderr:
        pytest.skip("no display available")
    return done


def test_a_scan_never_frees_window_parts():
    done = run("fixed")
    assert "DONE True True" in done.stdout and "wrong thread" not in done.stderr, done.stdout + done.stderr[-1500:]


def test_the_sweep_repeats_and_replaces_the_automatic_one(monkeypatch):
    calls, plans = [], []
    monkeypatch.setattr(gui_gc.gc, "disable", lambda: calls.append("off"))
    monkeypatch.setattr(gui_gc.gc, "collect", lambda: calls.append("sweep"))

    class Root:
        def after(self, ms, fn):
            plans.append((ms, fn))
    gui_gc.automatic_off()
    assert calls == ["off"] and not plans
    gui_gc.sweep(Root(), 7)
    plans[0][1]()
    plans[1][1]()
    assert calls == ["off"] + ["sweep"] * 3 and [ms for ms, _f in plans] == [7, 7, 7]


def test_the_app_turns_it_on_before_any_thread_starts():
    code = (ROOT / "everydayai-shield.py").read_text(encoding="utf-8")
    start = code.index("gui_gc.automatic_off()")
    assert start < code.index("self.engine.start()") and start < code.index("self.tray.start()")
    assert code.index("def run(self):") < code.index("gui_gc.sweep(self.root)") < code.index("self.root.mainloop()")


def test_the_tests_follow_the_same_rule():
    assert not gc.isenabled()
