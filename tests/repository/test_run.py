"""tests/run.py: every file is run once, and nothing that went wrong is counted as passed."""
import json
import subprocess
import sys

import pytest

from tests import run
from tests.support import ROOT


def test_every_file_is_in_exactly_one_group_and_the_windows_stay_together():
    names = run.files([])
    assert len(names) > 90 and len(set(names)) == len(names)
    for count in (1, 2, 7):
        groups = run.share(names, {}, count)
        assert len(groups) <= count and sorted(n for g in groups for n in g) == names
        assert sum(any(n in ("window/test_configure_tab.py", "window/test_dashboard.py", "window/test_about.py") for n in g) for g in groups) == 1


def test_the_known_slow_ones_exist():
    assert set(run.SLOW) <= set(run.files([]))


def test_the_slow_ones_are_spread(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "TESTS", tmp_path)
    names = [f"core/test_{c}.py" for c in "abcd"]
    (tmp_path / "core").mkdir()
    for n in names:
        (tmp_path / n).write_text("x")
    assert run.share(names, dict(zip(names, (10, 9, 1, 1))), 2) == [["core/test_a.py", "core/test_d.py"], ["core/test_b.py", "core/test_c.py"]]
    assert run.share(names[:1], {}, 5) == [names[:1]] and run.share([], {}, 3) == []
    monkeypatch.setattr(run, "SLOW", {names[3]: 50})                               # the first run on a PC
    assert run.share(names, {}, 2) == [[names[3]], names[:3]] and run.share(names, {names[3]: 0.1, names[0]: 60}, 2) == [[names[0]], names[1:]]
    (tmp_path / "window").mkdir()
    for n in "xyz":
        (tmp_path / f"window/test_{n}.py").write_text("def test_a(tab, root): pass" if n != "z" else "def test_a(tmp_path): pass")
    assert run.share([f"window/test_{n}.py" for n in "xyz"], {f"window/test_{n}.py": 5.0 for n in "xyz"}, 3) == [["window/test_x.py", "window/test_y.py"], ["window/test_z.py"]]


@pytest.mark.parametrize("wanted, some, not_all", [(["undo"], "undo/test_git_history.py", True), (["tests/undo/"], "undo/test_git_history.py", True), (["house"], "checks/test_house_rules.py", True),
                                                   (["core\\test_engine.py"], "core/test_engine.py", True), ([], "core/test_engine.py", False)])
def test_what_is_chosen(wanted, some, not_all):
    names = run.files(wanted)
    assert some in names and (len(names) < 20) is not_all


@pytest.fixture
def small(tmp_path, monkeypatch):
    """A project with its own small tests, run by a copy of run.py."""
    home = tmp_path / "project" / "tests"
    (home / "core").mkdir(parents=True)
    (home / "run.py").write_text((ROOT / "tests" / "run.py").read_text(encoding="utf-8"), encoding="utf-8")

    def go(*args, **files):
        for name, text in files.items():
            (home / "core" / f"test_{name}.py").write_text(text)
        done = subprocess.run([sys.executable, "-B", str(home / "run.py"), *args], capture_output=True, text=True, timeout=120)
        return done.returncode, done.stdout.strip().splitlines()
    go.home = home
    return go


GOOD = "def test_a(): pass\ndef test_b(): pass\n"


def test_all_is_well(small):
    code, said = small("-j", "2", one=GOOD, two="import pytest\ndef test_c(): pytest.skip('x')\ndef test_d(): pass\n")
    assert code == 0 and said[-1].startswith("3 passed, 1 skipped in ") and said[-1].endswith("(2 files, 2 at once)")
    assert set(json.loads((small.home / ".times.json").read_text())) == {"core/test_one.py", "core/test_two.py"}


@pytest.mark.parametrize("text, name", [("def test_c(): assert False", "test_two.py::test_c"), ("import nothing_like_this", "test_two.py"), ("import os\ndef test_c(): os._exit(0)", "ended without an answer (exit code 0)"),
                                        ("import pytest\n@pytest.fixture\ndef f(): raise OSError\ndef test_c(f): pass", "test_two.py::test_c")])
def test_what_went_wrong_is_named(small, text, name):
    code, said = small("-j", "2", one=GOOD, two=text)
    assert code == 1 and any(x.startswith("FAILED") and name in x for x in said) and "2 passed" in said[-1] and not (small.home / ".times.json").exists()


def test_nothing_to_run_is_no_success(small):
    assert small("other", one=GOOD) == (2, ["no test file has this name"])
    assert small(one="x = 1")[0] == 1
