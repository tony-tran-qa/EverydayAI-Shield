"""A check that could not look never says PASS. Every check that starts a program is run while its programs give no answer, an error or nothing."""
import importlib.util
import logging
import re
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

import engine
import process_utils
from engine import CheckRegistry, CheckResult, not_seen

ROOT = Path(__file__).resolve().parent.parent
QUIET = {"PASS"}
# These keep files of their own or need Windows, so their own tests hold the same rule.
OWN_TESTS = {"ai_binary_signatures": "test_check_ai_binary_signatures.py", "ai_service_block": "test_ai_block.py", "claude_desktop_update": "test_claude_desktop_update.py",
             "download_gates": "test_check_download_gates.py", "download_guard": "test_check_download_guard.py", "project_safety": "test_project_safety.py",
             "project_undo": "test_undo.py", "house_rules": "test_house_rules.py", "python_packages": "test_check_python_packages.py", "security_baseline": "test_check_security_baseline.py"}
STARTS_PROGRAMS = sorted(p.stem[6:] for p in (ROOT / "checks").glob("check_*.py") if re.search("run_hidden|ask_git", p.read_text(encoding="utf-8")))
HERE = [c for c in STARTS_PROGRAMS if c not in OWN_TESTS]
NOTHING_NEEDED = {("claude_code_permissions", "error"), ("claude_code_permissions", "nothing"), ("env_secrets_exposure", "error"), ("env_secrets_exposure", "nothing"),
                  ("mcp_package_integrity", "error"), ("mcp_package_integrity", "nothing"), ("mcp_package_integrity", "no answer"), ("mcp_package_integrity", "refused"),
                  ("clipboard_exfil", "nothing")}           # an empty clipboard, no version, no key: these are answers; and without MCP files nothing is started


def no_answer(*a, **k):
    raise subprocess.TimeoutExpired("x", k.get("timeout") or 5)


def refused(*a, **k):
    raise PermissionError


FAULTS = {"no answer": no_answer, "refused": refused, "error": lambda *a, **k: subprocess.CompletedProcess("x", 1, "", "denied"),
          "nothing": lambda *a, **k: subprocess.CompletedProcess("x", 0, "", "")}


def load(check_id):
    spec = importlib.util.spec_from_file_location("check_" + check_id, ROOT / "checks" / f"check_{check_id}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def registry(module, check_id="x", config=None):
    reg = object.__new__(CheckRegistry)
    reg.config, reg.logger, reg._checks, reg._blocked, reg._runner = config or {"checks": {}}, logging.getLogger("t"), {check_id: module}, {}, engine.CheckRunner(0.05)
    return reg


@pytest.fixture
def empty_home(tmp_path, monkeypatch):
    for name in ("USERPROFILE", "HOME", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA"):
        monkeypatch.setenv(name, str(tmp_path))
    return tmp_path


@pytest.mark.parametrize("fault", FAULTS)
@pytest.mark.parametrize("check_id", HERE)
def test_no_check_says_pass_when_its_programs_fail(check_id, fault, empty_home, monkeypatch):
    monkeypatch.setattr(process_utils.subprocess, "run", FAULTS[fault])
    result = registry(load(check_id), check_id).run_one(check_id)
    if (check_id, fault) not in NOTHING_NEEDED:
        assert result.status not in QUIET, result.message


def test_every_other_check_that_starts_programs_has_a_test_of_its_own():
    assert set(OWN_TESTS) <= set(STARTS_PROGRAMS)
    for name in OWN_TESTS.values():
        assert (ROOT / "tests" / name).is_file(), name


# ---- the rule in the engine

def test_a_pass_becomes_a_warning_that_says_what_was_not_seen():
    result = CheckResult("x", "PASS", "LOW", "All fine", ["a"])
    assert not_seen(result, []) is result
    one = not_seen(result, ["the clipboard"])
    assert (one.status, one.message, one.details) == ("WARN", "Not fully checked: the clipboard", ["Not looked at: the clipboard", "The rest: All fine", "a"]) and one.remediation
    assert not_seen(result, ["a", "b", "c"]).message == "Not fully checked: a (and 2 more)"
    assert result.status == "PASS" and result.details == ["a"]                       # a kept result is never changed


@pytest.mark.parametrize("status", ["FAIL", "WARN", "WARN-RISK", "ERROR"])
def test_a_finding_stays_a_finding(status):
    got = not_seen(CheckResult("x", status, "HIGH", "m", ["[!] bad"], remediation="do this"), ["the log"])
    assert (got.status, got.message, got.details, got.remediation) == (status, "m", ["[!] bad", "Not looked at: the log"], "do this")


def test_a_skipped_check_stays_skipped():
    skipped = CheckResult("x", "SKIP", "LOW", "m")
    assert not_seen(skipped, ["the log"]) is skipped


def test_the_engine_collects_for_each_check_and_starts_empty_each_time(monkeypatch):
    answers = [True, False]

    def run(config):
        if answers.pop(0):
            process_utils.could_not_look("the log")
            process_utils.could_not_look("the log")
        return CheckResult("x", "PASS", "LOW", "fine")
    reg = registry(SimpleNamespace(run=run))
    assert reg.run_one("x").message == "Not fully checked: the log" and reg.run_one("x").status == "PASS"


# ---- what run_hidden notes by itself

def collected(monkeypatch, fault, args, **more):
    missed = process_utils.start_looking()
    monkeypatch.setattr(process_utils.subprocess, "run", fault)
    try:
        process_utils.run_hidden(args, **more)
    except Exception:
        pass
    return missed


def test_a_command_without_an_answer_is_noted_by_its_name_only(monkeypatch):
    assert collected(monkeypatch, no_answer, ["/bin/reg", "query", "secret-name"], timeout=7) == ["reg gave no answer within 7 seconds"]
    assert collected(monkeypatch, refused, ["reg", "secret-name"]) == ["reg could not be started (PermissionError)"]

    def missing(*a, **k):
        raise FileNotFoundError
    assert collected(monkeypatch, missing, ["nvidia-smi"]) == []
    assert collected(monkeypatch, FAULTS["error"], ["reg"]) == []


def test_threads_do_not_mix_and_outside_a_check_nothing_is_kept():
    mine = process_utils.start_looking()
    other = []

    def work():
        process_utils.could_not_look("before any check")
        other.append(process_utils.start_looking())
        process_utils.could_not_look("theirs")
    t = threading.Thread(target=work)
    t.start()
    t.join()
    process_utils.could_not_look("mine")
    assert mine == ["mine"] and other == [["theirs"]]


# ---- files that cannot be read

def test_a_file_that_cannot_be_read_is_not_a_pass(empty_home, monkeypatch):
    broken = empty_home / "servers.json"
    broken.write_text("{broken", encoding="utf-8")
    monkeypatch.setattr(process_utils.subprocess, "run", FAULTS["nothing"])
    config = {"checks": {}, "mcp_paths": [str(broken)], "mcp_project_roots": []}
    for check_id in ("mcp_package_integrity", "mcp_injection_exposure", "mcp_baseline_drift"):
        module = load(check_id)
        result = registry(module, check_id, config).run_one(check_id)
        assert result.status not in QUIET and any("servers.json" in d and d.startswith("Not looked at") for d in result.details), (check_id, result)


@pytest.mark.parametrize("empty", ["netstat", "tasklist"])
def test_connections_need_both_lists(empty, monkeypatch):
    lists = {"netstat": "TCP 10.0.0.5:5 1.2.3.4:443 ESTABLISHED 12", "tasklist": '"other.exe","12","Console","1","5 K"', empty: ""}
    monkeypatch.setattr(process_utils.subprocess, "run", lambda args, **k: subprocess.CompletedProcess(args, 0, lists[args[0]], ""))
    assert load("network_beaconing").run({"checks": {}}).status == "ERROR"
