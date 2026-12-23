"""agent_gate_hooks: says so when a hook of the agent gate is gone or cannot work any more."""
import importlib.util
import json
import os
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from gate import chained

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_agent_gate_hooks", ROOT / "checks" / "check_agent_gate_hooks.py")
gh = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gh)
ALL = list(gh.HOOKS)


class Box:
    def __init__(self, tmp):
        self.tmp, self.gate = tmp, tmp / "gate"
        self.gate.mkdir()
        for name in ("hook.py", "answers.py", "python.exe"):
            (self.gate / name).write_text("", encoding="utf-8")
        self.settings, self.state = tmp / "claude" / "settings.json", tmp / "h" / "state.json"
        self.settings.parent.mkdir()
        self.config = {"checks": {gh.CHECK_ID: {"settings_file": str(self.settings), "projects_file": str(tmp / "projects.json"), "managed_folder": str(tmp / "managed"),
                                                "gate_folder": str(self.gate), "state_file": str(self.state), "log_folder": str(tmp / "log")}}}

    def hook(self, event, **over):
        entry = {"type": "command", "command": str(self.gate / "python.exe"), "args": ["-B", str(self.gate / gh.HOOKS[event])], **over}
        return {"matcher": "*", "hooks": [entry]}

    def connect(self, *events, **more):
        self.write({"hooks": {e: [self.hook(e)] for e in events}, **more})

    def write(self, data, path=None):
        Path(path or self.settings).write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")

    def run(self):
        return gh.run(self.config)

    def warn(self):
        r = self.run()
        assert r.status == "WARN" and r.remediation
        return [d[4:] for d in r.details if d.startswith("[~] ")]


@pytest.fixture(autouse=True)
def no_registry(monkeypatch):
    monkeypatch.setattr(gh.claude_settings.managed, "__defaults__", (gh.claude_settings.FOLDER, lambda: []))


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def test_never_connected_is_not_a_problem(box):
    assert box.run().status == "SKIP" and not box.state.exists()                      # no settings file at all
    box.write({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "other.exe"}]}]}, "disableAllHooks": True})
    assert box.run().status == "SKIP" and gh.acknowledge(box.config) == []


def test_all_four_in_place(box):
    box.connect(*ALL)
    r = box.run()
    assert r.status == "PASS" and "4 of 4" in r.message and "in place: PostToolUseFailure" in r.details and r.severity == "HIGH"


def test_the_answers_hooks_are_optional(box):
    box.connect("PreToolUse")
    assert box.run().status == "PASS"


def test_a_removed_hook_is_said_until_it_is_back(box):
    box.connect(*ALL)
    box.run()
    box.connect("PreToolUse", "PostToolUse", "PostToolUseFailure")
    assert box.warn() == box.warn() == ["The PermissionRequest hook is not in Claude Code's settings"]
    box.connect(*ALL)
    assert box.run().status == "PASS"
    box.settings.unlink()
    assert len(box.warn()) == 4


def test_acknowledge_holds_until_the_hook_is_back_and_goes_again(box):
    box.connect(*ALL)
    box.run()
    box.connect(*ALL[1:])
    assert gh.acknowledge(box.config) == ["The PreToolUse hook is not in Claude Code's settings"] and gh.acknowledge(box.config) == []
    r = box.run()
    assert r.status == "PASS" and r.details[0].startswith("acknowledged: The PreToolUse")
    box.connect(*ALL), box.run()
    box.connect(*ALL[1:])
    assert len(box.warn()) == 1
    gh.acknowledge(box.config)
    box.connect(*ALL[2:])
    assert box.warn() == ["The PermissionRequest hook is not in Claude Code's settings"]            # another problem is new


def test_a_hook_that_cannot_work(box, tmp_path):
    box.connect(*ALL)
    box.run()
    good = {e: [box.hook(e)] for e in ALL}
    for change, words in (({"args": ["-B", str(tmp_path / "other" / "gate" / "hook.py")]}, "another folder"), ({"command": str(tmp_path / "gone.exe")}, "program that does not exist")):
        box.write({"hooks": {**good, "PreToolUse": [box.hook("PreToolUse", **change)]}})
        [text] = box.warn()
        assert words in text
    box.write({"hooks": {**good, "PreToolUse": [{**box.hook("PreToolUse"), "matcher": "Bash"}]}})
    assert box.warn() == ["The PreToolUse hook looks at some tools only: Bash"]
    box.write({"hooks": {**good, "PreToolUse": [{**box.hook("PreToolUse"), "matcher": "Bash"}, box.hook("PreToolUse")]}})
    assert box.run().status == "PASS"                                                 # one good hook is enough
    (box.gate / "answers.py").unlink()
    assert len(box.warn()) == 3 and all("file that does not exist" in t for t in box.warn())


def test_the_hook_as_one_command_line_also_with_blanks(tmp_path):
    folder = tmp_path / "my folder"
    folder.mkdir()
    box = Box(folder)
    box.write({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": f'python -B "{box.gate / "hook.py"}"'}]}]}})
    assert box.run().status == "PASS"
    box2 = Box(tmp_path)
    box2.write({"hooks": {"PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": f"python {box2.gate / 'hook.py'}"}]}]}})
    assert box2.run().status == "PASS"


def test_switches_that_stop_every_hook(box, tmp_path):
    box.connect(*ALL, disableAllHooks=True)
    assert box.warn() == ["disableAllHooks is on in your settings: no hook runs there"]
    box.connect(*ALL, disableAllHooks=False, allowManagedHooksOnly=True)              # only managed settings may set the second one
    assert box.run().status == "PASS"
    (tmp_path / "managed").mkdir()
    box.write({"allowManagedHooksOnly": False, "disableAllHooks": False}, tmp_path / "managed" / "managed-settings.json")
    assert box.run().status == "PASS"
    box.write({"disableAllHooks": True}, box.settings.with_name("settings.local.json"))
    box.write({"allowManagedHooksOnly": True}, tmp_path / "managed" / "managed-settings.json")
    project = tmp_path / "Repo"
    (project / ".claude").mkdir(parents=True)
    box.write({"disableAllHooks": True}, project / ".claude" / "settings.json")
    box.write({"projects": {str(project): {}}}, tmp_path / "projects.json")
    texts = box.warn()
    assert [t.split(" is on in ")[1].split(":")[0] for t in texts] == ["your local settings", "project Repo", "managed settings (managed-settings.json)"]


def test_odd_and_broken_settings(box):
    box.connect(*ALL)
    box.run()
    box.write("{broken")
    assert box.warn() == ["Claude Code's settings file cannot be read, so the hooks cannot be checked"]
    for odd in ([], {"hooks": 5}, {"hooks": {"PreToolUse": 5}}, {"hooks": {"PreToolUse": [5, {"hooks": 5}, {"hooks": [5, {"command": 5}]}]}}):
        box.write(odd)
        assert box.run().status == "WARN"
    box.write({"projects": 5}, box.tmp / "projects.json")
    assert box.run().status == "WARN"


def test_a_damaged_memory_is_kept_aside(box):
    box.connect(*ALL)
    box.state.parent.mkdir()
    box.write("{broken", box.state)
    assert box.run().status == "PASS" and [p.name[:15] for p in box.state.parent.glob("*.bad-*")] == ["state.json.bad-"]
    box.write({"connected": 5, "acknowledged": None}, box.state)
    assert box.run().status == "PASS"


def test_a_folder_that_cannot_be_written_is_an_error(box, monkeypatch):
    box.connect(*ALL)
    monkeypatch.setattr(gh, "save_state", lambda *a: (_ for _ in ()).throw(PermissionError()))
    r = box.run()
    assert r.status == "ERROR" and "PermissionError" in r.message


def test_nothing_is_written_while_nothing_changes(box):
    box.connect(*ALL)
    box.run()
    before = box.state.stat().st_mtime_ns
    box.run()
    assert box.state.stat().st_mtime_ns == before


def test_the_hooks_are_the_ones_the_gate_has():
    from gate import answers
    assert set(answers.EVENTS) | {"PreToolUse"} == set(gh.HOOKS) and all((ROOT / "gate" / name).is_file() for name in gh.HOOKS.values())


# ---- the gate's own logs

def edit(path, old, new):
    """A later edit: the clock of a file can stand still for some milliseconds, so its time is set."""
    later = path.stat().st_mtime + 5
    path.write_bytes(path.read_bytes().replace(old, new))
    os.utime(path, (later, later))


def test_an_edit_that_hides_its_time_is_found_a_little_later(box, monkeypatch):
    box.connect(*ALL)
    now, log = datetime.now().astimezone(), box.tmp / "log"
    chained.append(log, "gate", {"n": 1}, now)
    path = log / f"gate-{now:%Y-%m-%d}.jsonl"
    stat = path.stat()
    assert box.run().status == "PASS"
    path.write_bytes(path.read_bytes().replace(b'"n": 1', b'"n": 7'))
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    assert box.run().status == "PASS"
    monkeypatch.setitem(gh._logs, "at", gh._logs["at"] - gh.LOGS_AGAIN)
    assert len(box.warn()) == 1


def test_a_changed_line_in_the_gates_log_is_a_warning(box):
    box.connect(*ALL)
    now = datetime.now().astimezone()
    log = box.tmp / "log"
    for i in range(3):
        chained.append(log, "gate", {"n": i}, now)
    assert box.run().status == "PASS"
    path = log / f"gate-{now:%Y-%m-%d}.jsonl"
    edit(path, b'"n": 1', b'"n": 7')
    [text] = box.warn()
    assert text.startswith(f"The gate's log was changed: {path.name}, line 2: ")
    assert gh.acknowledge(box.config) == [text] and box.run().status == "PASS"
    chained.append(log, "gate", {"n": 3}, now)
    assert box.run().status == "PASS"                                                 # still the acknowledged one
    edit(path, b'"n": 2', b'"n": 8')
    assert len(box.warn()) == 1


def test_a_deleted_day_is_seen_and_an_old_one_is_not_looked_at(box):
    box.connect(*ALL)
    now, log = datetime.now().astimezone(), box.tmp / "log"
    for days in (1, 40):
        when = now - timedelta(days=days)
        chained.append(log, "answers", {"n": 1}, when)
        (log / f"answers-{when:%Y-%m-%d}.jsonl").unlink()
    [text] = box.warn()
    assert text.endswith(f"answers-{now - timedelta(days=1):%Y-%m-%d}.jsonl is gone")


def test_the_logs_are_read_again_only_after_a_change(box, monkeypatch):
    box.connect(*ALL)
    now, log, calls = datetime.now().astimezone(), box.tmp / "log", []
    real = chained.problems
    monkeypatch.setattr(gh.chained, "problems", lambda *a: calls.append(1) or real(*a))
    chained.append(log, "gate", {"n": 1}, now)
    box.run(), box.run()
    assert len(calls) == 1
    chained.append(log, "gate", {"n": 2}, now)
    box.run()
    assert len(calls) == 2
