"""Is the PC locked, and was something copied."""
import os

import pytest

import desktop_state


@pytest.mark.parametrize("flags, locked", [(0, True), (1, False), (-1, False), (None, False)])
def test_locked_only_when_windows_says_so(monkeypatch, flags, locked):
    monkeypatch.setattr(desktop_state.os, "name", "nt")
    assert desktop_state.locked(lambda: flags) is locked


def test_no_answer_is_not_locked(monkeypatch):
    def none():
        raise OSError("no answer")
    monkeypatch.setattr(desktop_state.os, "name", "nt")
    assert desktop_state.locked(none) is False
    monkeypatch.setattr(desktop_state.os, "name", "posix")
    assert desktop_state.locked(lambda: 0) is False and desktop_state.copies() == 0


@pytest.mark.real_windows
@pytest.mark.skipif(os.name != "nt", reason="only Windows")
def test_windows_gives_an_answer():
    assert desktop_state._flags() in (0, 1, -1) and isinstance(desktop_state.locked(), bool) and desktop_state.copies() >= 0
