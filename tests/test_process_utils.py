"""Tests for process_utils: no console window for child processes."""

import subprocess
import sys
import time
from types import SimpleNamespace as NS

import pytest

import process_utils


def _capture(monkeypatch):
    seen = {}

    def fake_run(*args, **kwargs):
        seen["kwargs"] = kwargs
        return "ran"

    monkeypatch.setattr("process_utils.run_program", fake_run)
    return seen


def test_windows_adds_no_window_flag(monkeypatch):
    seen = _capture(monkeypatch)
    monkeypatch.setattr(process_utils, "_IS_WINDOWS", True)
    assert process_utils.run_hidden(["netstat"], capture_output=True) == "ran"
    assert seen["kwargs"]["creationflags"] == process_utils.CREATE_NO_WINDOW


def test_windows_keeps_flags_already_set(monkeypatch):
    seen = _capture(monkeypatch)
    monkeypatch.setattr(process_utils, "_IS_WINDOWS", True)
    detached = 0x00000008
    process_utils.run_hidden(["x"], creationflags=detached)
    assert seen["kwargs"]["creationflags"] == detached | process_utils.CREATE_NO_WINDOW


def test_other_systems_add_no_flag(monkeypatch):
    seen = _capture(monkeypatch)
    monkeypatch.setattr(process_utils, "_IS_WINDOWS", False)
    process_utils.run_hidden(["ls"])
    assert "creationflags" not in seen["kwargs"]


def test_popen_hidden_adds_flag(monkeypatch):
    seen = {}
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: seen.update(k) or "p")
    monkeypatch.setattr(process_utils, "_IS_WINDOWS", True)
    assert process_utils.popen_hidden(["x"]) == "p"
    assert seen["creationflags"] == process_utils.CREATE_NO_WINDOW


# ---- a started program is asked to run at full speed

def py(code):
    return [sys.executable, "-c", code]


def test_run_program_answers_like_subprocess_run():
    done = process_utils.run_program(py("import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"), capture_output=True, text=True)
    assert (done.returncode, done.stdout.strip(), done.stderr.strip()) == (3, "out", "err") and done.args[0] == sys.executable
    assert process_utils.run_program(py("import sys; print(sys.stdin.read().upper())"), input="abc", capture_output=True, text=True).stdout.strip() == "ABC"
    quiet = process_utils.run_program(py("pass"))
    assert quiet.returncode == 0 and quiet.stdout is None and quiet.stderr is None
    assert process_utils.run_program(py("pass"), check=True).returncode == 0
    with pytest.raises(subprocess.CalledProcessError) as failed:
        process_utils.run_program(py("print('said'); raise SystemExit(2)"), check=True, capture_output=True, text=True)
    assert failed.value.returncode == 2 and failed.value.stdout.strip() == "said"
    with pytest.raises(FileNotFoundError):
        process_utils.run_program(["no-such-program-here"])


def test_a_program_that_hangs_is_ended_in_time(monkeypatch):
    started, real, begin = [], subprocess.Popen, time.monotonic()
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: started.append(real(*a, **k)) or started[-1])
    with pytest.raises(subprocess.TimeoutExpired) as late:
        process_utils.run_program(py("import time; print('first', flush=True); time.sleep(60)"), capture_output=True, text=True, timeout=2)
    assert time.monotonic() - begin < 30 and "first" in late.value.stdout                         # it was ended, not waited for
    monkeypatch.setattr(real, "communicate", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        process_utils.run_program(py("import time; time.sleep(60)"))
    assert started[1].poll() is not None


def test_every_started_program_is_asked_with_its_own_handle(monkeypatch):
    asked = []
    monkeypatch.setattr(process_utils.full_speed, "ask", lambda handle=None: asked.append(handle))
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: NS(_handle=77))
    process_utils.popen_hidden(["x"])
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: NS())                               # another system: no handle, and never this program by mistake
    process_utils.popen_hidden(["x"])
    assert asked == [77, 0]
