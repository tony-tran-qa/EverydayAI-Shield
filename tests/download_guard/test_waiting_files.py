"""Files a scan engine had no time for wait, and are scanned in the next polls."""
import datetime
from types import SimpleNamespace

import download_guard as dg
from download_guard.engines import _BudgetedEngine

POLICY = dg.load_policy()
CLOCK = lambda: datetime.datetime(2026, 12, 23, 12, 0, 0)      # noqa: E731


class Engine(_BudgetedEngine):
    THREAT_RULE, UNKNOWN_RULE = "E01", "E02"

    def __init__(self, bad=(), ready=True, **kw):
        super().__init__(POLICY, None, None, **{"max_scans": 5, **kw})
        self.bad, self.ready, self.scanned = bad, ready, []
    def _may_run(self): return True
    def _prepare(self): return self.ready
    def _scan(self, event):
        self.scanned.append(event.path)
        return ("threat", "X") if event.path in self.bad else ("clean", "")


class Source:
    def __init__(self, *polls): self.polls = list(polls)
    def poll(self): return self.polls.pop(0) if self.polls else []


class Store:
    def __init__(self): self.rows = []
    def append(self, r): self.rows.append(r)
    def keys(self): return {r["key"] for r in self.rows}
    def recent(self, n): return self.rows[-n:]


def files(first, last, ext="zip"):
    return [dg.FileEvent(f"f{i}.{ext}", 10, i, {"zone_id": 3, "ext": ext}) for i in range(first, last)]


def same(path):
    return SimpleNamespace(st_size=10, st_mtime_ns=int(path[1:].split(".")[0]))


def pipe(engines, *polls, stat=same, **kw):
    store = Store()
    return dg.Pipeline(Source(*polls), [], [dg.TypeTriage(POLICY), *engines], dg.AlertOnly(), store, clock=CLOCK, stat=stat, **kw), store


def test_twelve_files_are_all_scanned_in_three_polls_and_each_once():
    e = Engine()
    p, _store = pipe([e], files(0, 12))
    counts = []
    for _ in range(4):
        counts.append((len(p.run_once()), len(e.scanned), p.waiting))
    assert counts == [(12, 5, 7), (0, 10, 2), (0, 12, 0), (0, 12, 0)] and sorted(e.scanned) == sorted(f"f{i}.zip" for i in range(12))


def test_the_waiting_files_come_before_new_ones():
    e = Engine()
    p, _store = pipe([e], files(0, 7), files(7, 14))
    p.run_once(), p.run_once()
    assert e.scanned[5:7] == ["f5.zip", "f6.zip"] and p.waiting == 4


def test_a_late_threat_gets_a_second_fuller_record():
    e = Engine(bad=("f1.exe",), max_scans=1)
    p, store = pipe([e], files(0, 2, "exe"))
    p.run_once()
    assert [r["severity"] for r in store.rows] == ["MEDIUM", "MEDIUM"]
    p.run_once()
    assert len(store.rows) == 3 and store.rows[2]["path"] == "f1.exe" and store.rows[2]["severity"] == "HIGH"
    assert {f["rule"] for f in store.rows[2]["findings"]} > {"E01"}


def test_a_late_clean_answer_adds_no_record():
    p, store = pipe([Engine(max_scans=1)], files(0, 2, "exe"))
    p.run_once()
    n = len(store.rows)
    p.run_once()
    assert len(store.rows) == n and p.waiting == 0


def test_a_file_that_changed_or_went_away_is_not_waited_for():
    def gone(path):
        raise FileNotFoundError(path)
    for stat in (gone, lambda p: SimpleNamespace(st_size=11, st_mtime_ns=same(p).st_mtime_ns), lambda p: SimpleNamespace(st_size=10, st_mtime_ns=99)):
        e = Engine(max_scans=1)
        p, _store = pipe([e], files(0, 3), stat=stat)
        p.run_once(), p.run_once()
        assert len(e.scanned) == 1 and p.waiting == 0


def test_only_the_engine_that_had_no_time_looks_again():
    quick, slow = Engine(), Engine(max_scans=1)
    p, _store = pipe([quick, slow], files(0, 3))
    for _ in range(3):
        p.run_once()
    assert len(quick.scanned) == 3 and len(slow.scanned) == 3 and p.waiting == 0


def test_an_engine_that_may_not_run_makes_nothing_wait():
    e = Engine(ready=False)
    p, _store = pipe([e], files(0, 9))
    p.run_once()
    assert p.waiting == 0 and e.postponed == []


def test_an_engine_that_stops_being_ready_lets_go():
    e = Engine(max_scans=1)
    p, _store = pipe([e], files(0, 3))
    p.run_once()
    e.ready = False
    p.run_once()
    assert p.waiting == 0 and e.postponed == []


def test_the_list_is_bounded_and_says_what_it_dropped():
    p, _store = pipe([Engine(max_scans=1)], files(0, 6), max_waiting=2)
    p.run_once()
    assert p.waiting == 2 and p.dropped == 3


def test_the_seconds_budget_also_makes_files_wait():
    now = [0.0]
    e = Engine(clock=lambda: now[0], total_seconds=10)
    e._scan = lambda ev: (now.__setitem__(0, now[0] + 6), ("clean", ""))[1]
    p, _store = pipe([e], files(0, 5))
    p.run_once()
    assert p.waiting == 3
