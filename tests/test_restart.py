import json
import os
import sys
import types

import pytest

import restart as r


def test_app_command_runs_the_script_under_the_same_python_or_the_built_program():
    assert r.app_command("pythonw.exe", "app.py", ["--debug"]) == ["pythonw.exe", "app.py", "--debug"]
    assert r.app_command("shield.exe", "app.py", ["--debug"], frozen=True) == ["shield.exe", "--debug"]


def test_helper_command_is_a_list_with_no_shell_and_carries_the_command_as_json():
    cmd = ["C:\\Program Files\\Python\\pythonw.exe", "C:\\a b\\app.py", "x y"]
    h = r.helper_command("py", 41, cmd, "log.txt", helper="restart.py")
    assert h[:3] == ["py", "-I", "restart.py"] and json.loads(h[h.index("--cmd") + 1]) == cmd and h[h.index("--wait") + 1] == "41"


def test_spawn_restart_starts_the_helper_detached_and_reports_failure_without_raising():
    seen = {}
    ok = r.spawn_restart(7, ["a", "b"], "l.txt", "/work", python="py", popen=lambda cmd, **kw: seen.update(cmd=cmd, kw=kw))
    assert ok and seen["cmd"][0] == "py" and seen["kw"]["cwd"] == "/work" and seen["kw"]["stdin"] is not None
    assert ("creationflags" in seen["kw"]) == (os.name == "nt") and ("start_new_session" in seen["kw"]) == (os.name != "nt")

    def boom(*a, **k):
        raise OSError("no")
    assert r.spawn_restart(7, ["a"], "l", "/", popen=boom) is False


def test_wait_for_exit_returns_when_the_process_ends_and_gives_up_after_the_timeout():
    states = iter([True, True, False])
    assert r.wait_for_exit(1, 5, alive=lambda p: next(states), sleep=lambda s: None) is True
    t = [0.0]
    def clock():
        t[0] += 1.0
        return t[0]
    assert r.wait_for_exit(1, 3, alive=lambda p: True, sleep=lambda s: None, clock=clock) is False


def test_pid_alive_sees_this_process_and_not_a_finished_one():
    assert r.pid_alive(os.getpid()) is True
    import subprocess
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait()
    assert r.pid_alive(p.pid) is False


class Child:
    def __init__(self, code=None):
        self.code, self.pid = code, 99
    def poll(self):
        return self.code


def run_relaunch(wait=True, popen=None):
    lines = []
    code = r.relaunch(5, ["app"], "log", popen=popen or (lambda *a, **k: Child()), wait=lambda pid: wait, sleep=lambda s: None,
                      write=lambda path, text: lines.append(text))
    return code, lines


def test_relaunch_starts_the_new_copy_only_after_the_old_one_ended_and_logs_that_it_runs():
    code, lines = run_relaunch()
    assert code == 0 and "running (pid 99)" in lines[0]


def test_relaunch_does_nothing_when_the_old_copy_never_ends():
    started = []
    code, lines = run_relaunch(wait=False, popen=lambda *a, **k: started.append(1))
    assert code == 1 and started == [] and "nothing was started" in lines[0]


def test_relaunch_reports_a_new_copy_that_cannot_start_or_ends_at_once():
    def boom(*a, **k):
        raise FileNotFoundError("x")
    code, lines = run_relaunch(popen=boom)
    assert code == 2 and "could not start" in lines[0] and "FileNotFoundError" in lines[0]
    code, lines = run_relaunch(popen=lambda *a, **k: Child(code=3))
    assert code == 2 and "exit code 3" in lines[0]


def test_note_writes_one_line_and_starts_again_when_the_log_is_too_big(tmp_path):
    p = str(tmp_path / "sub" / "restart.log")
    r.note(p, "one", now=lambda f: "T")
    r.note(p, "two", now=lambda f: "T")
    assert open(p).read() == "T one\nT two\n"
    with open(p, "a") as fh:
        fh.write("x" * (r.LOG_LIMIT_BYTES + 1))
    r.note(p, "three", now=lambda f: "T")
    assert open(p).read() == "T three\n"
    r.note(str(tmp_path / "f" / "g.log") + "\0bad", "never raises")


@pytest.mark.parametrize("argv", [[], ["--wait", "x", "--log", "l", "--cmd", "[]"], ["--wait", "1", "--log", "l", "--cmd", "[]"],
                                  ["--wait", "1", "--log", "l", "--cmd", "[1]"], ["--wait", "1", "--log", "l", "--cmd", "not json"],
                                  ["--wait", "1", "--log", "l", "--cmd", "\"x\""], ["--wait", "1", "--log"]])
def test_main_refuses_a_bad_command_line_without_starting_anything(argv):
    assert r.main(argv) == 64


def test_main_runs_the_helper_with_the_given_command(monkeypatch):
    got = {}
    monkeypatch.setattr(r, "relaunch", lambda pid, command, log: got.update(pid=pid, command=command, log=log) or 0)
    assert r.main(["--wait", "12", "--log", "L", "--cmd", json.dumps(["a", "b"])]) == 0
    assert got == {"pid": 12, "command": ["a", "b"], "log": "L"}


def test_the_helper_really_waits_for_the_old_process_then_starts_the_new_one(tmp_path):
    """End to end with real processes: an old process that ends after a moment, then a new one that writes a file."""
    import subprocess
    old = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(1)"])
    __import__("threading").Thread(target=old.wait, daemon=True).start()       # reap it, as the OS does for a real parent-less process
    marker = tmp_path / "started.txt"
    new = [sys.executable, "-c", f"import time; open(r'{marker}', 'w').write('up'); time.sleep(4)"]
    t0 = __import__("time").monotonic()
    helper = subprocess.Popen(r.helper_command(sys.executable, old.pid, new, str(tmp_path / "r.log")))
    assert helper.wait(timeout=30) == 0
    assert marker.read_text() == "up" and __import__("time").monotonic() - t0 >= 1.0
    assert "running" in (tmp_path / "r.log").read_text()
