"""Where the tests are: every check has a file of tests with its name, and no file lies outside the folders that tests/README.md describes."""
import re

from tests.support import ROOT

TESTS = ROOT / "tests"
FILES = [p.relative_to(TESTS) for p in TESTS.rglob("test_*.py") if "__pycache__" not in p.parts]


def test_every_check_has_a_file_of_tests_with_its_name():
    have = {p.stem.removeprefix("test_") for p in FILES if p.parts[0] not in ("window", "core")}
    checks = {p.stem.removeprefix("check_") for p in (ROOT / "checks").glob("check_*.py")}
    assert checks and checks - have == set()


def test_every_folder_is_described_and_holds_what_it_says():
    told = set(re.findall(r"`(\w+)/`", (TESTS / "README.md").read_text(encoding="utf-8").split("## Rules")[0]))
    there = {p.name for p in TESTS.iterdir() if p.is_dir() and p.name != "__pycache__"}
    assert told == there and {p.parts[0] for p in FILES} == there - {"support"}
    assert not [p.as_posix() for p in FILES if len(p.parts) != 2]


def test_only_the_window_tests_open_a_window():
    opens = re.compile(r"(?m)^\s*(?:import tkinter|from tkinter|tk = pytest\.importorskip)|\bload_app\(")
    assert [p.as_posix() for p in FILES if p.parts[0] not in ("window", "repository") and opens.search((TESTS / p).read_text(encoding="utf-8"))] == []
