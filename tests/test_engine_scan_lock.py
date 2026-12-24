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


def test_a_change_during_a_scan_brings_another_scan():
    reg = BlockingRegistry()
    engine, told = make_engine(reg), []
    engine.logger = type("L", (), {"info": lambda self, m: told.append(m), "debug": lambda *a: None, "error": lambda *a: None})()
    first = threading.Thread(target=engine._scan)
    first.start()
    assert reg.entered.wait(5)
    engine.run_now(changed=True)                              # for example: an update was made and a button pressed
    for _ in range(100):
        if told:
            break
        threading.Event().wait(0.05)
    assert told[0].endswith("another one follows") and reg.calls == 1
    reg.release.set()
    first.join(5)
    assert reg.calls == 2                                     # one more, not one for every press, and then it stops
    engine._scan()
    assert reg.calls == 3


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


# ---- progress of the first scan

def registry_with(tmp_path, names, slow=()):
    from types import SimpleNamespace

    from engine import CheckRegistry, CheckResult
    reg = CheckRegistry(tmp_path, {"checks": {}}, logging.getLogger("t"), trust=SimpleNamespace(scan=lambda: []))
    for name in names:
        reg._checks[name] = SimpleNamespace(run=lambda config, n=name: CheckResult(n, "PASS", "LOW", "ok"), RUN_LAST=name in slow)
    return reg


def test_slow_checks_run_last_and_every_result_is_told(tmp_path):
    seen = []
    results = registry_with(tmp_path, ["a", "b", "c", "d"], slow=("a", "c")).run_all(on_result=lambda r, n: seen.append(([x.check_id for x in r], n)))
    assert [r.check_id for r in results] == ["b", "d", "a", "c"]
    assert seen == [(["b"], 4), (["b", "d"], 4), (["b", "d", "a"], 4)]
    assert len(registry_with(tmp_path, ["a"]).run_all()) == 1


def test_progress_is_told_in_the_first_scan_only_and_not_too_often(tmp_path, monkeypatch):
    import engine as e
    clock = iter([100.0, 100.5, 102.0, 200.0, 300.0, 400.0])
    monkeypatch.setattr(e.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(e.CheckRegistry, "_run", lambda self, i, m, c: m.run({}))
    eng, seen = make_engine(registry_with(tmp_path, ["a", "b", "c", "d"])), []
    eng.add_progress(lambda r, n: seen.append((len(r), n)))
    eng.add_progress(lambda r, n: 1 / 0)
    eng._scan()
    assert seen == [(1, 4), (3, 4)] and len(eng.last_results) == 4
    eng._scan()
    assert seen == [(1, 4), (3, 4)]
