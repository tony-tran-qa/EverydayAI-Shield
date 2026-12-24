"""The tests make and close many windows, and some tests start threads: memory is cleaned up on the main thread only (why: gui_gc.py)."""
import gc

EVERY = 50
_count = [0]


def pytest_configure(config):
    gc.disable()


def pytest_runtest_logfinish(nodeid, location):
    _count[0] += 1
    if _count[0] % EVERY == 0:
        gc.collect()
