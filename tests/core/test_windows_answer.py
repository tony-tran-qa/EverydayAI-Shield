"""windows_answer.py: one fixed question to Windows, asked again only when the last answer is old."""
import types

import pytest

import windows_answer

CFG = {"max_cache_age_seconds": 900, "query_timeout_seconds": 60}


@pytest.fixture
def windows(monkeypatch):
    """Windows gives `says[0]`; asked holds what was started."""
    box = types.SimpleNamespace(says=['{"a": 1}'], asked=[])

    def run(args, **k):
        box.asked.append((args, k))
        if isinstance(box.says[0], Exception):
            raise box.says[0]
        return types.SimpleNamespace(stdout=box.says[0], stderr="", returncode=0)
    monkeypatch.setattr("process_utils.run_program", run)
    return box


@pytest.mark.parametrize("text, found", [('{"a": 1}', {"a": 1}), ('WARNING: something\n{"a": {}}', {"a": {}}), ("", None), (None, None), ("no JSON", None), ("{broken", None), ("[1, 2]", None), ('5 {"a": 1} x', None)])
def test_what_the_script_printed(text, found):
    assert windows_answer.parse(text) == found


def test_one_fixed_command_without_the_modules_of_another_powershell(windows, monkeypatch):
    monkeypatch.setenv("PSModulePath", "C:\\Program Files\\PowerShell\\7\\Modules")
    assert windows_answer.Question("Get-Thing").ask(12) == {"a": 1}
    args, how = windows.asked[0]
    assert args == ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-Thing"] and how["timeout"] == 12 and how["env"] and all(k.upper() != "PSMODULEPATH" for k in how["env"])


@pytest.mark.parametrize("said", [TimeoutError(), OSError(), "no JSON"])
def test_no_answer_is_none_and_is_not_kept(windows, said):
    question = windows_answer.Question("x")
    windows.says[0] = said
    assert question.answer(CFG, lambda: 1.0) is None and question.last is None
    windows.says[0] = '{"a": 2}'
    assert question.answer(CFG, lambda: 2.0) == {"a": 2}


def test_an_answer_is_used_until_it_is_too_old(windows):
    question = windows_answer.Question("x")
    asked = [question.answer(CFG, lambda now=now: now) and len(windows.asked) for now in (100.0, 100.0, 999.9, 1000.0, 1001.0, 90.0)]
    assert asked == [1, 1, 1, 2, 2, 3]                                            # the last: the clock went back
    windows.says[0] = OSError()
    assert question.answer(CFG, lambda: 5000.0) is None                           # an old answer does not stand in for one that failed
    every_time = {**CFG, "max_cache_age_seconds": 0}
    windows.says[0] = "{}"
    question.answer(every_time, lambda: 1.0), question.answer(every_time, lambda: 1.0)
    assert len(windows.asked) == 6


@pytest.mark.parametrize("change, active", [({}, True), ({"mode": "Passive Mode"}, False), ({"mode": "SxS Passive Mode"}, False), ({"mode": "EDR Block Mode"}, False), ({"antivirus": False}, False), ({"realtime": False}, False), ({"error": "X"}, False),
                                            ({"mode": None}, True)])
def test_when_defender_is_the_one_that_blocks(change, active):
    assert windows_answer.defender_active({"mode": "Normal", "antivirus": True, "realtime": True, **change}) is active
    assert windows_answer.defender_active({}) is windows_answer.defender_active(None) is False
