"""Tests that ScanEngine never runs two scans at once (startup run_now + timer loop, manual Scan now)."""

import logging
import threading

from engine import ScanEngine


class BlockingRegistry:
    def __init__(self):
        self.calls = 0
        self.entered = threading.Event()
        self.release = threading.Event()

    def run_all(self):
        self.calls += 1
        self.entered.set()
        self.release.wait(5)
        return []


def make_engine(registry):
    return ScanEngine(registry, {"scan_interval_seconds": 60}, logging.getLogger("test-engine"))


def test_overlapping_scan_is_skipped():
    reg = BlockingRegistry()
    engine = make_engine(reg)
    first = threading.Thread(target=engine._scan)
    first.start()
    assert reg.entered.wait(5)
    engine._scan()  # arrives while the first scan is still running
    assert reg.calls == 1
    reg.release.set()
    first.join(5)


def test_next_scan_runs_after_the_first_finishes():
    reg = BlockingRegistry()
    reg.release.set()
    engine = make_engine(reg)
    engine._scan()
    engine._scan()
    assert reg.calls == 2


def test_lock_is_released_when_a_scan_raises():
    class Boom:
        calls = 0

        def run_all(self):
            Boom.calls += 1
            raise RuntimeError("check crashed")

    engine = make_engine(Boom())
    for _ in range(2):
        try:
            engine._scan()
        except RuntimeError:
            pass
    assert Boom.calls == 2