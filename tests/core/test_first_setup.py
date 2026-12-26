"""Setting up Shield on a PC that it has never seen. Nothing is installed here: every step gets a stand-in."""
import json
import os
import re
import sys
from pathlib import Path

import pytest

import start_errors
from engine import CheckResult
from first_setup import __main__ as setup
from first_setup import facts, first_scan, install, judge, report
from tests.support import ROOT

GOOD = {
    "windows": {"build": 26200}, "language": {"english": True}, "python": {"version": [3, 14, 2], "bits": 64, "window": True, "venv": True},
    "folder": {"writes": True, "problem": "", "free_mb": 9000, "in_temp": False, "cloud": "", "network": False, "longest_path": 100, "marked_from_web": False}, "files": {"missing": [], "not_as_published": []},
    "protection": {"smart_app_control": 0, "controlled_folders": 0, "long_paths": 0}, "powershell": {"works": True, "mode": "FullLanguage"}, "tools": dict.fromkeys(facts.TOOLS, True),
    "network": {"proxy": False, "pypi.org": True, "files.pythonhosted.org": True}, "user": {"administrator": False}, "shield": {"runs": False}}


def with_(group, **values):
    return {**GOOD, group: {**GOOD[group], **values}}


def said(found):
    return [(a.level, a.id) for a in judge.judge(found)]


# ---- what the facts mean

def test_a_good_pc_gets_no_word():
    assert said(GOOD) == [] and said(with_("windows", build=17763)) == [] and said(with_("python", version=[3, 11, 0])) == []


@pytest.mark.parametrize("group, values, level, id_", [
    ("python", dict(version=[3, 10, 9]), "STOP", "python_old"), ("python", dict(window=False), "STOP", "python_window"), ("python", dict(venv=False), "STOP", "python_venv"), ("python", dict(bits=32), "NOTE", "python_32"),
    ("windows", dict(build=17762), "STOP", "windows_old"), ("folder", dict(in_temp=True), "STOP", "in_temp"), ("folder", dict(writes=False, problem="PermissionError 13"), "STOP", "folder_locked"),
    ("folder", dict(free_mb=399), "STOP", "no_space"), ("files", dict(missing=["engine.py"]), "STOP", "files_missing"), ("files", dict(not_as_published=[("check_x.py", "changed")]), "STOP", "files_changed"),
    ("shield", dict(runs=True), "STOP", "runs"), ("folder", dict(network=True), "NOTE", "network_folder"), ("folder", dict(cloud="onedrive"), "NOTE", "cloud_folder"), ("folder", dict(longest_path=251), "NOTE", "long_paths"),
    ("folder", dict(marked_from_web=True), "NOTE", "marked"), ("protection", dict(smart_app_control=1), "NOTE", "smart_app_control"), ("protection", dict(controlled_folders=1), "NOTE", "controlled_folders"),
    ("powershell", dict(works=False), "NOTE", "powershell"), ("powershell", dict(mode="ConstrainedLanguage"), "NOTE", "powershell_limited"), ("tools", dict(schtasks=False), "NOTE", "tools"),
    ("network", {"pypi.org": False}, "NOTE", "offline"), ("network", {"files.pythonhosted.org": False}, "NOTE", "offline"), ("user", dict(administrator=True), "NOTE", "administrator"), ("language", dict(english=False), "NOTE", "language")])
def test_each_thing_in_the_way_has_its_word_and_what_to_do(group, values, level, id_):
    found = judge.judge(with_(group, **values))
    assert [(a.level, a.id) for a in found] == [(level, id_)] and found[0].what and len(found[0].fix) > 10


def test_what_could_not_be_told_never_stops_the_setup():
    unknown = {name: {"problem": "OSError"} for name in GOOD}
    assert all(level == "NOTE" for level, _id in said(unknown)) and said({}) == []
    assert said({**GOOD, "powershell": {"problem": "TimeoutExpired"}}) == [("NOTE", "powershell")]


def test_long_names_are_no_problem_when_windows_allows_them_and_git_or_nmap_may_be_missing():
    long_ = with_("folder", longest_path=300)
    assert said({**long_, "protection": {**GOOD["protection"], "long_paths": 1}}) == [] and said(with_("tools", git=False, npm=False, nmap=False)) == []


def test_what_stops_stands_first():
    assert [level for level, _id in said({**with_("user", administrator=True), **{"files": {"missing": ["a"]}, "shield": {"runs": True}, "language": {"english": False}}})] == ["STOP", "STOP", "NOTE", "NOTE"]


# ---- the facts

def test_one_fact_that_cannot_be_told_costs_no_other_one():
    def bad():
        raise ValueError("no")

    def good():
        return {"a": 1}
    found = facts.gather((bad, good))
    assert found["bad"]["problem"] == "ValueError: no" and found["good"]["a"] == 1 and found["good"]["ms"] >= 0


def test_the_folder_is_really_tried(tmp_path, monkeypatch):
    monkeypatch.setattr(facts.tempfile, "gettempdir", lambda: str(tmp_path / "tmp"))
    (tmp_path / "OneDrive" / "a").mkdir(parents=True)
    (tmp_path / "OneDrive" / "a" / "file.txt").write_text("x")
    f = facts.folder(str(tmp_path / "OneDrive"))
    assert f["writes"] and f["cloud"] == "onedrive" and not f["in_temp"] and f["longest_path"] == len(str(tmp_path / "OneDrive" / "a" / "file.txt")) and os.listdir(tmp_path / "OneDrive") == ["a"]
    (tmp_path / "tmp" / "x").mkdir(parents=True)
    assert facts.folder(str(tmp_path / "tmp" / "x"))["in_temp"]
    monkeypatch.setattr("builtins.open", lambda *a, **k: (_ for _ in ()).throw(PermissionError(13, "no")))
    assert facts.folder(str(tmp_path / "OneDrive"))["problem"] == "PermissionError 13"


def test_shield_itself_is_looked_for(tmp_path, monkeypatch):
    monkeypatch.setattr("single_instance.running", lambda: True)
    assert facts.shield(str(tmp_path)) == {"runs": True, "set_up_before": False, "own_settings": False}
    (tmp_path / ".venv").mkdir()
    (tmp_path / "config.local.json").write_text("{}")
    monkeypatch.setattr("single_instance.running", lambda: False)
    assert facts.shield(str(tmp_path)) == {"runs": False, "set_up_before": True, "own_settings": True}


def test_no_fact_is_missing_because_of_a_mistake_in_the_code(monkeypatch):
    """gather() keeps every error to itself, so a wrong name would be seen by nobody."""
    monkeypatch.setattr(facts, "ask", lambda *a: (0, "FullLanguage 5.1"))
    monkeypatch.setattr(facts.socket, "create_connection", lambda *a: (_ for _ in ()).throw(OSError()))
    wrong = {n: f["problem"] for n, f in facts.gather().items() if "problem" in f and f["problem"]}
    assert set(wrong) <= {"windows", "language", "protection", "user"} if os.name != "nt" else wrong == {}


def test_this_copy_is_whole(tmp_path):
    assert facts.files()["missing"] == [] and facts.files()["not_as_published"] == []
    (tmp_path / "checks").mkdir()
    assert "engine.py" in facts.files(str(tmp_path))["missing"]


def test_the_files_can_be_read_by_an_old_python():
    """They have to say that it is too old."""
    import ast
    for name in ("facts.py", "judge.py", "report.py", "__main__.py", "__init__.py", "install.py"):
        ast.parse((ROOT / "first_setup" / name).read_text(encoding="utf-8"), feature_version=(3, 7))
    ast.parse((ROOT / "start_errors.py").read_text(encoding="utf-8"), feature_version=(3, 7))


# ---- the report

PC = {"USERPROFILE": "C:\\Users\\Zoë", "USERNAME": "Zoë", "COMPUTERNAME": "HOME-PC"}


def test_no_name_goes_into_the_report():
    text = report.clean('C:\\Users\\Zoë\\x c:/users/zoë/y {"p": "C:\\\\Users\\\\Zoë\\\\z"} on HOME-PC by Zoë, not Zoëlla', PC)
    assert "zoë" not in text.lower().replace("zoëlla", "") and "HOME-PC" not in text and "Zoëlla" in text and text.count("%USERPROFILE%") == 3
    assert report.clean("a or ab", {"USERNAME": "ab"}) == "a or ab"                                # too short to be told from a word


def test_steps_are_written_down_as_they_go(tmp_path):
    shown = []
    r = report.Report(str(tmp_path), say=shown.append)
    assert r.step("one", lambda: 7) == 7 and r.step("two", lambda: 1 / 0) is None and r.step("three", lambda: 1 / 0, needed=False) is None
    r.save(done=False)
    data, log = json.loads(Path(r.file).read_text(encoding="utf-8")), Path(r.log).read_text(encoding="utf-8")
    assert [(s["ok"], s["needed"]) for s in data["steps"]] == [(True, True), (False, True), (False, False)] and "ZeroDivisionError" in data["steps"][1]["problem"] and data["done"] is False
    assert "Traceback" in log and not any("Traceback" in s for s in shown) and any("FAILED two" in s for s in shown) and any("NOTE  three" in s for s in shown)


def test_a_report_that_cannot_be_written_stops_nothing(tmp_path):
    r = report.Report(str(tmp_path / "gone"), say=lambda _t: None)
    r.line("x")
    r.save()


def test_only_the_last_ten_are_kept_and_nothing_else_is_touched(tmp_path):
    for n in range(12):
        (tmp_path / f"setup_2026-01-{n + 1:02}_000000.log").write_text("")
        (tmp_path / f"setup_2026-01-{n + 1:02}_000000.json").write_text("")
    (tmp_path / "setup_start.log").write_text("")
    (tmp_path / "notes.txt").write_text("")
    report.Report(str(tmp_path)).tidy()
    names = sorted(os.listdir(tmp_path))
    assert len(names) == 22 and "setup_2026-01-03_000000.log" in names and "setup_2026-01-02_000000.log" not in names and {"notes.txt", "setup_start.log"} <= set(names)


def test_the_report_stands_outside_of_shields_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert report.home() == str(tmp_path / "EverydayAI-Shield" / "setup")
    (tmp_path / "file").write_text("")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "file"))
    monkeypatch.setattr(report.tempfile, "gettempdir", lambda: str(tmp_path / "t"))
    assert report.home() == str(tmp_path / "t" / "EverydayAI-Shield" / "setup")


# ---- the steps

class Runs:
    def __init__(self, bad=()):
        self.asked, self.bad, self.env = [], bad, None

    def __call__(self, command, seconds, env=None):
        self.asked.append(command)
        self.env = env
        if any(b in " ".join(command) for b in self.bad):
            raise RuntimeError("exit code 1: no")
        return ""


def test_the_packages_are_the_ones_of_requirements_txt():
    assert [re.split(">=", p)[0] for p in install.wanted()] == list(install.PACKAGES)


def test_a_python_folder_is_made_only_when_it_is_needed(tmp_path):
    here = Runs()
    assert "already" in install.own_python(str(tmp_path), here) and len(here.asked) == 1
    gone = Runs(bad=["import sys, pip"])
    install.own_python(str(tmp_path), gone)
    assert gone.asked[-1] == [sys.executable, "-m", "venv", "--clear", str(tmp_path / ".venv")]


def test_one_package_that_cannot_be_had_does_not_cost_the_others():
    runs = Runs(bad=["Pillow"])
    with pytest.raises(RuntimeError, match="^Pillow>=.*no\\)$"):
        install.packages(str(ROOT), runs)
    assert len(runs.asked) == 3 and all("--only-binary" in a for a in runs.asked)


def test_the_names_of_the_shortcut_are_no_part_of_the_script():
    runs = Runs()
    install.shortcut("C:\\It's mine; exit", runs)
    assert "mine" not in " ".join(runs.asked[0]) and runs.env["ES_SCRIPT"].endswith("everydayai-shield.py") and runs.env["ES_FOLDER"] == "C:\\It's mine; exit"


def test_the_window_parts_are_loaded_with_the_new_python():
    runs = Runs()
    install.window(str(ROOT), runs)
    assert runs.asked[0][0] == install.python_of(str(ROOT)) and runs.env["PYTHONPATH"] == str(ROOT)


def test_a_program_that_fails_is_told_with_its_last_words():
    with pytest.raises(RuntimeError, match="exit code 3: the reason"):
        install.run([sys.executable, "-c", "print('the reason'); raise SystemExit(3)"], 30)
    assert install.run([sys.executable, "-c", "print('fine')"], 30) == "fine"


# ---- the first scan

def test_the_first_scan_tells_times_and_errors_but_not_what_was_found():
    made = [CheckResult("a", "PASS", "LOW", "fine"), CheckResult("b", "WARN", "LOW", "C:\\secret\\file", ["private"]), CheckResult("c", "ERROR", "LOW", "Check crashed: no", ["why"]), CheckResult("d", "WARN", "LOW", "Not fully checked: the tasks")]

    class Registry:
        def run_all(self, on_result):
            for n in range(1, len(made)):
                on_result(made[:n], len(made))
            return made
    found = first_scan.scan(registry=Registry())
    assert [r["status"] for r in found["checks"]] == ["PASS", "WARN", "ERROR", "WARN"] and "secret" not in json.dumps(found) and "private" not in json.dumps(found)
    assert found["checks"][2]["problem"] == "Check crashed: no why" and found["checks"][3]["not_seen"].endswith("the tasks") and all(r["seconds"] >= 0 for r in found["checks"])
    assert first_scan.in_words({**found, "seconds": 2}) == "4 checks in 2 seconds: 1 fine, 2 to look at, 1 could not run"


# ---- all of it

class Steps:
    def __init__(self, bad=""):
        self.done = []
        for name in ("own_python", "packages", "window", "shortcut", "start"):
            setattr(self, name, lambda name=name: self.done.append(name) or (1 / 0 if name == bad else None))


SCAN = {"seconds": 1, "checks": [{"check": "a", "status": "ERROR", "seconds": 1, "problem": "broken"}, {"check": "b", "status": "WARN", "seconds": 0, "not_seen": "Not fully checked: x"}]}


@pytest.mark.parametrize("bad, installed, done", [("", True, 4), ("packages", True, 4), ("shortcut", True, 4), ("own_python", False, 1), ("window", False, 3)])
def test_what_is_needed_stops_it_and_what_is_not_does_not(tmp_path, bad, installed, done):
    r, steps = report.Report(str(tmp_path), say=lambda _t: None), Steps(bad)
    assert setup.put_in(r, steps=steps, scan=lambda: SCAN) is installed and len(steps.done) == done and ("first_scan" in r.data) is installed


def test_a_first_scan_that_fails_does_not_undo_the_installation(tmp_path):
    shown, steps = [], Steps()
    r = report.Report(str(tmp_path), say=shown.append)
    assert setup.put_in(r, start=True, steps=steps, scan=lambda: 1 / 0) and steps.done[-1] == "start" and r.data["first_scan"] is None
    setup.put_in(r, steps=steps, scan=lambda: SCAN)
    assert any("a: broken" in s for s in shown) and not any("b: Not" in s for s in shown) and "b: Not fully" in Path(r.log).read_text(encoding="utf-8")


@pytest.mark.parametrize("words, facts_, code, installs", [([], GOOD, 0, 1), (["check"], GOOD, 0, 0), ([], with_("shield", runs=True), 1, 0), (["check"], with_("shield", runs=True), 1, 0), (["what"], GOOD, 2, 0)])
def test_the_three_ways_to_start_it(tmp_path, words, facts_, code, installs):
    asked, r = [], report.Report(str(tmp_path), say=lambda _t: None)
    assert setup.main(words, r, lambda rep: setup.look(rep, lambda: facts_), lambda rep, start: asked.append(start) or True) == code and len(asked) == installs
    if code < 2:
        assert json.loads(Path(r.file).read_text(encoding="utf-8"))["facts"]["windows"] and "Nothing was sent" in Path(r.log).read_text(encoding="utf-8")


def test_the_batch_files_have_the_line_ends_and_words_that_windows_needs():
    for name in ("setup.bat", "start_shield.bat"):
        raw = (ROOT / name).read_bytes()
        assert raw.count(b"\r\n") == raw.count(b"\n") and raw.isascii()
    text = (ROOT / "setup.bat").read_text()
    labels = set(re.findall(r"^:(\w+)", text, re.M))
    assert set(re.findall(r"(?:goto|call) :?(\w+)", text)) - {"eof"} <= labels and "shift /1" in text                       # a plain shift moves the name of the batch file as well


# ---- an error before the window is there

def test_an_error_at_the_start_is_shown_and_written_down(tmp_path):
    shown = []
    start_errors._state["folder"] = str(tmp_path)
    try:
        raise ImportError("no such part")
    except ImportError as exc:
        start_errors.tell(type(exc), exc, exc.__traceback__, shown.append)
    assert "no such part" in shown[0] and "setup.bat" in shown[0] and "Traceback" in (tmp_path / "logs" / "start_error.log").read_text(encoding="utf-8")


def test_it_goes_elsewhere_when_shields_folder_is_locked_and_does_not_grow_for_ever(tmp_path, monkeypatch):
    (tmp_path / "locked").write_text("")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    start_errors._state["folder"] = str(tmp_path / "locked")
    path = start_errors.write("one")
    assert path.startswith(str(tmp_path / "local"))
    monkeypatch.setattr(start_errors, "LIMIT", 10)
    start_errors.write("two")
    assert "one" not in Path(path).read_text() and "two" in Path(path).read_text()
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "locked"))
    assert start_errors.write("three") == ""


def test_the_program_watches_from_its_first_line():
    text = (ROOT / "everydayai-shield.py").read_text(encoding="utf-8")
    assert text.index("start_errors.watch(") < text.index("import tkinter") and text.index("start_errors.done()") < text.index("    app.run()")
    before = sys.excepthook
    start_errors.watch("x")
    assert sys.excepthook is start_errors.tell
    start_errors.done()
    start_errors.done()
    assert sys.excepthook is before
