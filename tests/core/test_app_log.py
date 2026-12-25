"""Shield's own log: a new file every day and at a size, old files go, only changes are written, and nothing here can stop the program."""
import csv
import logging
import os
import re
import time
from datetime import date, datetime, timedelta
from types import SimpleNamespace

import pytest

import app_log
import engine
import self_use
from app_log import DayAndSizeHandler, NAME
from engine import CheckRegistry, CheckResult


def record(text):
    return logging.LogRecord("x", logging.INFO, "f", 1, text, None, None)


def names(folder):
    return sorted(p.name for p in folder.iterdir())


@pytest.fixture
def day():
    return SimpleNamespace(now=date(2026, 12, 23))


@pytest.fixture
def make(tmp_path, day):
    made = []

    def one(**k):
        h = DayAndSizeHandler(tmp_path, today=lambda: day.now, **k)
        made.append(h)
        return h
    yield one
    for h in made:
        h.close()


def test_a_new_file_every_day(tmp_path, make, day):
    h = make()
    h.emit(record("one"))
    h.emit(record("two"))
    day.now += timedelta(days=1)
    (tmp_path / (NAME + ".2020-01-01")).write_text("old")
    h.emit(record("three"))
    h.emit(record("four"))
    assert names(tmp_path) == [NAME, NAME + ".2026-12-23"]
    assert (tmp_path / NAME).read_text() == "three\nfour\n" and (tmp_path / (NAME + ".2026-12-23")).read_text() == "one\ntwo\n"


def test_a_file_from_yesterday_is_turned_at_the_first_line(tmp_path, make, day):
    (tmp_path / NAME).write_text("old\n")
    os.utime(tmp_path / NAME, (datetime(2026, 12, 20, 12).timestamp(),) * 2)
    make().emit(record("new"))
    assert (tmp_path / (NAME + ".2026-12-20")).read_text() == "old\n" and (tmp_path / NAME).read_text() == "new\n"


def test_more_than_one_file_in_a_day(tmp_path, make):
    h = make(max_file=10)
    for n in range(12):
        h.emit(record(f"0123456{n:02d}"))                                    # 10 bytes with the line end
    parts = [NAME + ".2026-12-23"] + [f"{NAME}.2026-12-23.{n}" for n in range(2, 12)]
    assert names(tmp_path) == sorted([NAME, *parts]) and (tmp_path / parts[9]).read_text() == "012345609\n"


def test_what_is_kept(tmp_path, make, day):
    def old(name, size=1):
        (tmp_path / name).write_bytes(b"x" * size)
    for name in (NAME + ".2026-11-22", NAME + ".2026-11-23", NAME + ".2026-12-01", "other.log.2020-01-01", NAME + ".backup", NAME + ".2020-01-01.txt"):
        old(name)
    make(keep_days=30).tidy()
    assert names(tmp_path) == sorted([NAME + ".2026-11-23", NAME + ".2026-12-01", "other.log.2020-01-01", NAME + ".backup", NAME + ".2020-01-01.txt"])
    for n in ("", ".2", ".10"):
        old(NAME + ".2026-12-02" + n, 40)
    make(max_all=80).tidy()
    assert [n for n in names(tmp_path) if "2026" in n] == [NAME + ".2026-12-02.10", NAME + ".2026-12-02.2"]
    make(max_all=40).tidy()
    assert [n for n in names(tmp_path) if "2026" in n] == [NAME + ".2026-12-02.10"]


def test_a_file_in_use_does_not_lose_a_line(tmp_path, make, day, monkeypatch):
    h = make()
    h.emit(record("one"))
    day.now += timedelta(days=1)
    real = app_log.Path.rename
    monkeypatch.setattr(app_log.Path, "rename", lambda *a: (_ for _ in ()).throw(PermissionError()))
    h.emit(record("two"))
    assert (tmp_path / NAME).read_text() == "one\ntwo\n"
    monkeypatch.setattr(app_log.Path, "rename", real)
    h.emit(record("three"))
    assert (tmp_path / (NAME + ".2026-12-23")).read_text() == "one\ntwo\n" and (tmp_path / NAME).read_text() == "three\n"


def test_setup_twice_writes_once_and_debug_lines_only_when_asked(tmp_path):
    try:
        app_log.setup(tmp_path)
        logger = app_log.setup(tmp_path)
        logger.info("line")
        logger.debug("step")
        text = (tmp_path / NAME).read_text()
        assert re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \| INFO     \| EverydayAI-Shield \| line\n", text)
        engine.setup_logger(tmp_path, 7, True).debug("step")
        assert "DEBUG    | EverydayAI-Shield | step" in (tmp_path / NAME).read_text()
        assert [h.keep_days for h in logger.handlers if isinstance(h, DayAndSizeHandler)] == [7]
    finally:
        for h in [h for h in logger.handlers if getattr(h, "of_app_log", False)]:
            logger.removeHandler(h)
            h.close()
        logger.setLevel(logging.NOTSET)


def test_a_second_copy_adds_one_line_and_never_fails(tmp_path):
    (tmp_path / NAME).write_text("x" * 100 + "\n")
    app_log.note(tmp_path, "WARNING", "A second start")
    assert (tmp_path / NAME).read_text().splitlines()[1].endswith("| WARNING  | EverydayAI-Shield | A second start") and names(tmp_path) == [NAME]
    app_log.note(tmp_path / NAME, "INFO", "no folder")


@pytest.mark.parametrize("argv, minutes", [([], None), (["--other", "5"], None), (["--debug"], 10), (["--debug", "5"], 5), (["--debug=2.5"], 2.5), (["--debug", "x"], 10), (["--debug", "nan"], 10),
                                           (["--debug", "0"], 0.1), (["--debug=99999"], 1440), (["--debugger"], None)])
def test_the_debug_option(argv, minutes):
    assert app_log.debug_minutes(argv) == minutes


# ---- what Shield itself uses

ROW = {"pid": 7, "cpu_percent": 1.5, "memory_mb": 80.0, "private_mb": None, "handles": 300, "threads": 5}


def log_of():
    lines = []
    return lines, SimpleNamespace(info=lambda t: lines.append(t), warning=lambda t: lines.append("! " + t))


def until(ready):
    for _ in range(200):
        if ready():
            return
        time.sleep(0.01)
    raise AssertionError("it did not happen")


@pytest.mark.filterwarnings("error::pytest.PytestUnhandledThreadExceptionWarning")
def test_one_line_after_the_start_and_no_file_without_debug(tmp_path):
    lines, logger = log_of()
    watch = app_log.UseWatch(tmp_path, logger, None, lambda: ROW, first=0.01)
    watch.start()
    until(lambda: not watch._thread.is_alive())
    assert lines == ["Used 0.01 seconds after the start: process 7, processor 1.5% of one core, memory 80.0 MB (not known private), 300 handles, 5 Python threads"] and names(tmp_path) == []


def test_with_debug_a_row_again_and_again_until_it_is_stopped(tmp_path):
    lines, logger = log_of()
    watch = app_log.UseWatch(tmp_path, logger, 0.0002, lambda: ROW, first=0.01)
    watch.start()
    rows = lambda: list(csv.DictReader(open(next(tmp_path.glob("shield_use_*.csv")), encoding="utf-8"))) if names(tmp_path) else []      # noqa: E731
    until(lambda: len(rows()) >= 3)
    watch.stop()
    until(lambda: not watch._thread.is_alive())
    assert len(lines) == 1 and {r["pid"] for r in rows()} == {"7"} and rows()[2]["handles"] == "300" and rows()[0]["time"]


def test_old_use_files_go_and_others_stay(tmp_path):
    for name in ("shield_use_20261122.csv", "shield_use_20261123.csv", "shield_use_x.csv", "mine.csv"):
        (tmp_path / name).write_text("x")
    app_log.UseWatch(tmp_path, None, 1, lambda: ROW).write(ROW, datetime(2026, 12, 23))
    assert names(tmp_path) == ["mine.csv", "shield_use_20261123.csv", "shield_use_20261223.csv", "shield_use_x.csv"]


def test_a_look_that_fails_is_one_line_and_nothing_more(tmp_path):
    lines, logger = log_of()
    watch = app_log.UseWatch(tmp_path, logger, 0.0002, lambda: 1 / 0, first=0.01)
    watch.start()
    until(lambda: not watch._thread.is_alive())
    assert lines == ["! What Shield uses could not be read (ZeroDivisionError)"]


def test_the_meter():
    looks = iter([{"cpu": 1.0}, {"pid": 1, "cpu": 1.5, "memory": 3 * self_use.MB, "private": None, "handles": 2, "threads": 3}] * 2)
    clock = iter([0.0, 10.0, 10.0, 10.0])
    assert self_use.Meter(lambda: next(looks), lambda: next(clock)).read() == {"pid": 1, "cpu_percent": 5.0, "memory_mb": 3.0, "private_mb": None, "handles": 2, "threads": 3}
    assert self_use.Meter(lambda: next(looks), lambda: next(clock)).read()["cpu_percent"] == 0.0


def test_the_share_is_since_the_reading_before():
    looks, clock = iter([{"cpu": 1.0}] + [{"pid": 1, "cpu": c, "memory": None, "private": None, "handles": None, "threads": 1} for c in (2.0, 2.5)]), iter([0.0, 10.0, 11.0])
    meter = self_use.Meter(lambda: next(looks), lambda: next(clock))
    assert [meter.read()["cpu_percent"] for _ in range(2)] == [10.0, 50.0]


def test_a_real_look():
    row = self_use.Meter().read()
    assert row["pid"] == os.getpid() and row["threads"] >= 1
    if os.name == "nt":
        assert row["memory_mb"] > 5 and row["private_mb"] > 5 and row["handles"] > 10


# ---- only changes are written

def test_a_check_is_written_when_it_says_something_else(caplog):
    reg = object.__new__(CheckRegistry)
    reg.logger = logging.getLogger("say")
    caplog.set_level(logging.DEBUG, "say")

    def said(status, message, details=()):
        caplog.clear()
        reg._say(CheckResult("c", status, "HIGH", message, list(details)))
        return [r.message.strip() for r in caplog.records if r.levelno >= logging.INFO], len(caplog.records)
    assert said("PASS", "ok", ["a"]) == (["[PASS] c: ok"], 2)
    assert said("PASS", "ok", ["a"]) == ([], 2)
    assert said("FAIL", "bad", ["b"]) == (["[PASS -> FAIL] c: bad", "└─ b"], 2)
    assert said("FAIL", "bad", ["b"]) == ([], 2)
    assert said("FAIL", "worse", ["b"]) == (["[FAIL] c: worse", "└─ b"], 2)
