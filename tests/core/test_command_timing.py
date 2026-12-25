"""run_hidden logs slow or failed commands, by program name only."""

import logging
import os
import subprocess
import sys

import pytest

import process_utils


def test_fast_command_is_not_logged(caplog):
    with caplog.at_level(logging.DEBUG, logger="EverydayAI-Shield"):
        process_utils.run_hidden([sys.executable, "-c", "pass"], capture_output=True)
    assert not caplog.records


def test_slow_command_is_logged_without_arguments(caplog, monkeypatch):
    monkeypatch.setattr(process_utils, "SLOW_COMMAND_SECONDS", 0.0)
    with caplog.at_level(logging.DEBUG, logger="EverydayAI-Shield"):
        process_utils.run_hidden([sys.executable, "-c", "print('secret-arg')"], capture_output=True)
    assert "slow after" in caplog.text
    assert "secret-arg" not in caplog.text


def test_timeout_is_logged_and_raised(caplog):
    with caplog.at_level(logging.DEBUG, logger="EverydayAI-Shield"):
        with pytest.raises(subprocess.TimeoutExpired):
            process_utils.run_hidden([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2)
    assert "TimeoutExpired after" in caplog.text

def test_work_that_may_take_minutes_is_not_called_slow(caplog, monkeypatch):
    monkeypatch.setattr(process_utils, "SLOW_COMMAND_SECONDS", 0.0)
    process_utils.run_hidden([sys.executable, "-c", "pass"], timeout=process_utils.LONG_WORK_SECONDS)
    assert "slow" not in caplog.text
    process_utils.run_hidden([sys.executable, "-c", "pass"], timeout=process_utils.LONG_WORK_SECONDS - 1)
    assert "slow after" in caplog.text


def test_own_processes_are_this_one_and_its_children():
    with process_utils.popen_hidden([sys.executable, "-c", "input()"], stdin=subprocess.PIPE) as child:
        mine = process_utils.own_processes()
        child.communicate(b"\n")
    assert str(os.getpid()) in mine and str(os.getppid()) not in mine
    assert (str(child.pid) in mine) == (os.name == "nt")
