"""All tests, several at once:  python tests/run.py            everything
                             python tests/run.py undo core   only these folders (or files, or a part of a name)
                             python tests/run.py -j 1        one after the other

It shares the files out over a few pytest programs, the slow ones first, and adds up what they say. Plain `pytest` does the same work in one program. How long each file took is kept in
tests/.times.json (never in git), so the next run is shared out better. Exit code: 0 when every test passed.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TIMES = TESTS / ".times.json"
OPENS = re.compile(r"def \w+\([^)]*\broot\b")             # a test that is given the window
START, LIMIT, MOST = 0.8, 600, 8                       # seconds a pytest needs to begin; seconds until one is ended; how many at once
SLOW = {"undo/test_git_history.py": 27, "checks/test_project_safety.py": 23, "window/test_configure_tab.py": 8}      # for the first run on a PC: these say it with their work, not with their size


def files(wanted) -> list:
    every = sorted(p.relative_to(TESTS).as_posix() for p in TESTS.rglob("test_*.py") if "__pycache__" not in p.parts)
    return [f for f in every if not wanted or any(f == w or f.startswith(w.rstrip("/") + "/") or w in Path(f).stem for w in (w.replace("\\", "/").removeprefix("tests/") for w in wanted))]


def times() -> dict:
    try:
        return {str(k): float(v) for k, v in json.loads(TIMES.read_text(encoding="utf-8")).items()}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


def share(names, known: dict, count: int) -> list:
    """The files in `count` groups that take about the same time. A file that is not known yet counts by its size. Those that open the window stay together: two programs would fight over the focus."""
    cost = {n: known.get(n) or SLOW.get(n) or (TESTS / n).stat().st_size / 20000 for n in names}
    alone = [n for n in names if n.startswith("window/") and OPENS.search((TESTS / n).read_text(encoding="utf-8"))]
    groups = [[sum(cost[n] for n in alone), alone]] if alone else []
    groups += [[0.0, []] for _ in range(max(count, 1) - len(groups))]
    for name in sorted(set(names) - set(alone), key=lambda n: (-cost[n], n)):
        least = min(groups, key=lambda g: g[0] + (0 if g[1] else START))
        least[0] += cost[name] + (0 if least[1] else START)
        least[1].append(name)
    return [sorted(g[1]) for g in groups if g[1]]


class Notes:
    """What one pytest found, for the program that started it."""
    def __init__(self):
        self.counts, self.times, self.bad = Counter(), Counter(), []

    def pytest_runtest_logreport(self, report):
        self.times[report.nodeid.split("::")[0].removeprefix("tests/")] += report.duration
        if report.failed:
            self.counts["failed" if report.when == "call" else "error"] += 1
            self.bad.append(report.nodeid)
        elif report.skipped:
            self.counts["skipped"] += 1
        elif report.when == "call":
            self.counts["passed"] += 1

    def pytest_collectreport(self, report):
        if report.failed:
            self.counts["error"] += 1
            self.bad.append(report.nodeid)
        elif report.skipped:
            self.counts["skipped"] += 1


def worker(out: str, names: list) -> int:
    import pytest
    notes = Notes()
    code = pytest.main(["-q", "-p", "no:cacheprovider", "--tb=short", "--no-header", *(str(TESTS / n) for n in names)], plugins=[notes])
    Path(out).write_text(json.dumps({"code": int(code), "counts": notes.counts, "times": notes.times, "bad": notes.bad}), encoding="utf-8")
    return int(code)


def run(wanted, count: int, say=print) -> int:
    names, began = files(wanted), time.monotonic()
    if not names:
        say("no test file has this name")
        return 2
    try:
        from full_speed import ask                          # Windows 11 slows down programs without a visible window
    except ImportError:
        def ask(_handle): pass
    known, total, slow, bad, talk = times(), Counter(), {}, [], []
    groups = share(names, known, min(count, len(names)))
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        started = []
        for n, group in enumerate(groups):
            out, text = Path(folder) / f"{n}.json", Path(folder) / f"{n}.txt"
            with open(text, "wb") as fh:
                started.append((subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()), "--worker", str(out), *group], cwd=TESTS.parent, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
                                                 creationflags=0x08000000 if os.name == "nt" else 0), out, text, group))
        for child, *_rest in started:
            ask(getattr(child, "_handle", None) or 0)
        for child, out, text, group in started:
            try:
                child.wait(max(1.0, LIMIT - (time.monotonic() - began)))
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            try:
                one = json.loads(out.read_text(encoding="utf-8"))
            except (OSError, ValueError):                      # it was ended, or it crashed: none of its files counts as passed
                one = {"code": 9, "counts": {"error": 1}, "times": {}, "bad": [f"a pytest ended without an answer (exit code {child.returncode}): {', '.join(group)}"]}
            total.update(one["counts"])
            slow.update(one["times"])
            bad += one["bad"]
            if one["code"]:
                talk.append(text.read_text(encoding="utf-8", errors="replace")[-20000:])
    for text in talk:
        say(text)
    for name in bad:
        say(f"FAILED {name}")
    if not bad and slow:
        TIMES.write_text(json.dumps({**known, **{k: round(v, 2) for k, v in sorted(slow.items())}}, indent=0), encoding="utf-8")
    ok = not talk and total["passed"] > 0
    say(", ".join(f"{total[k]} {k}" for k in ("failed", "error", "passed", "skipped") if total[k]) + f" in {time.monotonic() - began:.0f}s ({len(names)} files, {len(groups)} at once)")
    return 0 if ok else 1


def main(argv) -> int:
    if argv[:1] == ["--worker"]:
        return worker(argv[1], argv[2:])
    count = max(1, min(MOST, (os.cpu_count() or 2) - 1))
    if argv[:1] == ["-j"]:
        count, argv = max(1, int(argv[1])), argv[2:]
    return run(argv, count)


if __name__ == "__main__":
    sys.path[0] = str(TESTS.parent)                      # not this folder: its undo or bulletins would hide the program's own
    sys.exit(main(sys.argv[1:]))
