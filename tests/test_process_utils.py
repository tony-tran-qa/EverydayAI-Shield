"""Tests for process_utils: no console window for child processes."""

import subprocess

import process_utils


def _capture(monkeypatch):
    seen = {}

    def fake_run(*args, **kwargs):
        seen["kwargs"] = kwargs
        return "ran"

    monkeypatch.setattr(subprocess, "run", fake_run)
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