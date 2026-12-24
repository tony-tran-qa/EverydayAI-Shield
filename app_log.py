"""Shield's own log: one file, everydayai-shield.log, that cannot grow without end.

A new file begins every day, and also when the file of today passes MAX_FILE. The old ones are called everydayai-shield.log.2026-12-23 and, when a day
needs more than one, everydayai-shield.log.2026-12-23.2 and so on. Files older than the days in the settings go, and then the oldest while all of them
together are over MAX_ALL. A log line that cannot be written never stops the program.

`--debug [minutes]` (10 when left out) writes every step to the log, and what Shield itself uses to logs\\shield_use_<day>.csv.
"""
from __future__ import annotations

import csv
import logging
import math
import os
import re
import threading
import time
from datetime import date, datetime, timedelta
from pathlib import Path

import self_use

NAME = "everydayai-shield.log"
FORMAT, TIMES = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s", "%Y-%m-%d %H:%M:%S"
MAX_FILE, MAX_ALL = 5 * 1024 * 1024, 50 * 1024 * 1024
OLD = re.compile(re.escape(NAME) + r"\.(\d{4}-\d{2}-\d{2})(?:\.(\d+))?")
USE = re.compile(r"shield_use_(\d{8})\.csv")
FIRST_USE_SECONDS, USE_DAYS = 5, 30
MINUTES, LEAST, MOST = 10.0, 0.1, 1440.0


class DayAndSizeHandler(logging.FileHandler):
    def __init__(self, folder, keep_days: int = 30, max_file: int = MAX_FILE, max_all: int = MAX_ALL, today=date.today):
        self.folder, self.keep_days, self.max_file, self.max_all, self._today = Path(folder), keep_days, max_file, max_all, today
        self.folder.mkdir(parents=True, exist_ok=True)
        path = self.folder / NAME
        self._day = date.fromtimestamp(path.stat().st_mtime) if path.exists() and path.stat().st_size else today()
        super().__init__(path, encoding="utf-8", delay=True)

    def emit(self, record):
        try:
            if self._today() != self._day or (self.folder / NAME).stat().st_size >= self.max_file:
                self._turn()
        except OSError:                               # no file yet, or another copy has it open: go on in the same file
            pass
        super().emit(record)

    def _turn(self):
        self.close_stream()
        day = self._day
        taken = [int(m[2] or 1) for m in map(OLD.fullmatch, (p.name for p in self.folder.iterdir())) if m and m[1] == day.isoformat()]
        (self.folder / NAME).rename(self.folder / (f"{NAME}.{day.isoformat()}" + (f".{max(taken) + 1}" if taken else "")))
        self._day = self._today()                     # only after it worked: a file that is in use now is turned later
        self.tidy()

    def close_stream(self):
        if self.stream:
            self.stream.close()
            self.stream = None

    def tidy(self):
        """Only files with this log's own names."""
        old = sorted((m[1], int(m[2] or 1), p) for p in self.folder.iterdir() if (m := OLD.fullmatch(p.name)))
        first, size = (self._today() - timedelta(days=self.keep_days)).isoformat(), sum(p.stat().st_size for _d, _n, p in old)
        for day, _n, path in old:
            if day >= first and size <= self.max_all:
                break
            size -= path.stat().st_size
            path.unlink()


def setup(folder, keep_days: int = 30, debug: bool = False) -> logging.Logger:
    logger = logging.getLogger("EverydayAI-Shield")
    logger.setLevel(logging.DEBUG if debug else logging.INFO)
    for old in [h for h in logger.handlers if getattr(h, "of_app_log", False)]:
        logger.removeHandler(old)
        old.close()
    to_file, to_console = DayAndSizeHandler(folder, keep_days), logging.StreamHandler()
    to_file.setFormatter(logging.Formatter(FORMAT, TIMES))
    to_console.setFormatter(logging.Formatter("%(levelname)-8s | %(message)s"))
    to_console.setLevel(logging.INFO)
    for handler in (to_file, to_console):
        handler.of_app_log = True
        logger.addHandler(handler)
    return logger


def note(folder, level: str, text: str):
    """One line from a second copy that is about to end. It never starts a new file: the first copy does that."""
    try:
        Path(folder).mkdir(parents=True, exist_ok=True)
        with open(Path(folder) / NAME, "a", encoding="utf-8") as fh:
            fh.write(f"{datetime.now():{TIMES}} | {level:<8} | EverydayAI-Shield | {text}\n")
    except OSError:
        pass


def debug_minutes(argv) -> float | None:
    """None without --debug; else the minutes between two lines in the use file: --debug, --debug 5, --debug=5."""
    for n, arg in enumerate(argv):
        if arg == "--debug" or arg.startswith("--debug="):
            text = arg.partition("=")[2] or (argv[n + 1] if n + 1 < len(argv) else "")
            try:
                minutes = float(text)
            except ValueError:
                return MINUTES
            return min(MOST, max(LEAST, minutes)) if math.isfinite(minutes) else MINUTES
    return None


class UseWatch:
    """What Shield itself uses. One line in the log soon after the start; with `minutes` also a row in the use file again and again.
    On its own thread, so it also says something while the window hangs."""

    def __init__(self, folder, logger, minutes: float | None = None, read=None, first: float = FIRST_USE_SECONDS):
        self.folder, self.logger, self.minutes, self.first = Path(folder), logger, minutes, first
        self._read, self._end, self._thread = read or self_use.Meter().read, threading.Event(), None

    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True, name="UseWatch")
        self._thread.start()

    def stop(self):
        self._end.set()

    def _run(self):
        wait = self.first
        while not self._end.wait(wait):
            try:
                row = self._read()
                if wait == self.first:
                    self.logger.info(f"Used {self.first:g} seconds after the start: {self_use.describe(row)}")
                if self.minutes:
                    self.write(row)
            except Exception as exc:                 # a look at oneself must never cost the program
                self.logger.warning(f"What Shield uses could not be read ({type(exc).__name__})")
                return
            if not self.minutes:
                return
            wait = self.minutes * 60

    def write(self, row: dict, now: datetime | None = None):
        now = now or datetime.now()
        path = self.folder / f"shield_use_{now:%Y%m%d}.csv"
        new = not path.exists()
        with open(path, "a", newline="", encoding="utf-8") as fh:
            out = csv.DictWriter(fh, ["time", *row])
            if new:
                out.writeheader()
            out.writerow({"time": now.strftime(TIMES), **row})
        if new:
            for old in self.folder.iterdir():
                m = USE.fullmatch(old.name)
                if m and m[1] < f"{now - timedelta(days=USE_DAYS):%Y%m%d}":
                    old.unlink()
