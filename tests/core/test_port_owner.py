"""port_owner.py: which program file is behind a process number, and is it the genuine one."""
import os

import pytest

import port_owner
from port_owner import Owners, image_path

ENV = {"SystemRoot": r"C:\Windows", "ProgramFiles": r"C:\Program Files", "ProgramFiles(x86)": r"C:\Program Files (x86)", "ProgramData": r"C:\ProgramData"}
SPOOLER = r"%SystemRoot%\System32\spoolsv.exe"


def owners(services=None, files=None, visible=None, env=ENV):
    """`services`: [(name, pid)]; `files`: {name: ImagePath}; `visible`: {pid: path, or an exception}"""
    def running():
        if isinstance(services, Exception):
            raise services
        calls.append(1)
        return list(services or [])

    def service_file(name):
        if name not in (files or {}):
            raise FileNotFoundError
        return files[name]

    def process_file(pid):
        found = (visible or {}).get(pid)
        if isinstance(found, Exception):
            raise found
        return found
    calls: list = []
    o = Owners(running, service_file, process_file, env)
    o.calls = calls
    return o


@pytest.mark.parametrize("text, want", [
    (r'"C:\Program Files\A b\x.exe" -k y', r"C:\Program Files\A b\x.exe"), (r"%SystemRoot%\system32\svchost.exe -k netsvcs -p", r"C:\Windows\system32\svchost.exe"),
    (r"C:\Program Files\A b\x.exe -run", r"C:\Program Files\A b\x.exe"), (r"\SystemRoot\System32\drivers\x.exe", r"C:\Windows\System32\drivers\x.exe"), (r"\??\C:\x\y.exe", r"C:\x\y.exe"),
    (r"System32\x.exe", r"C:\Windows\System32\x.exe"), (r"%Nowhere%\x.exe", r"%Nowhere%\x.exe"), (r"C:\x.exe.old\y.exe", r"C:\x.exe.old\y.exe"), (r"C:\x\driver.sys", r"C:\x\driver.sys"), ("", ""), (None, "")])
def test_the_file_in_a_service_entry(text, want):
    assert image_path(text, ENV) == want


def test_a_hidden_process_is_found_by_its_service():
    o = owners([("jhi_service", 5892), ("a", 7), ("b", 7), ("c", 8), ("d", 8), ("gone", 9)],
               {"jhi_service": r"C:\Windows\System32\DriverStore\x\jhi_service.exe", "a": r"%SystemRoot%\System32\svchost.exe -k a", "b": r"c:\windows\system32\svchost.exe -k b", "c": r"C:\1.exe", "d": r"C:\2.exe"},
               {5: r"C:\seen.exe", 6: PermissionError()})
    assert o.file("5892").endswith("jhi_service.exe") and o.file(5) == r"C:\seen.exe"
    assert o.file(7).lower() == r"c:\windows\system32\svchost.exe"                          # two services in one process
    assert o.file(8) == o.file(9) == o.file(6) == o.file(1) == o.file("x") == o.file(None) == ""   # two files, unknown file, not a service, not a number
    assert len(o.calls) == 1                                                                # the list is read once


@pytest.mark.parametrize("name, path, home", [
    ("svchost.exe", r"C:\Windows\System32\svchost.exe", True), ("SVCHOST.EXE", r"c:\windows\system32\svchost.exe", True), ("svchost.exe", r"C:\Windows\svchost.exe", False), ("svchost.exe", r"C:\Program Files\svchost.exe", False),
    ("svchost.exe", r"C:\Windows\System32\other.exe", False), ("svchost.exe", r"C:\Users\x\System32\svchost.exe", False), ("svchost.exe", r"C:\Windows\System32\..\Temp\svchost.exe", False),
    ("MsMpEng.exe", r"C:\ProgramData\Microsoft\Windows Defender\Platform\4\MsMpEng.exe", True), ("MsMpEng.exe", r"C:\ProgramData\x\MsMpEng.exe", False), ("LenovoVantageService.exe", r"C:\Program Files (x86)\Lenovo\LenovoVantageService.exe", True),
    ("NahimicService.exe", r"C:\Windows\System32\NahimicService.exe", True), ("NahimicService.exe", r"C:\Windowsx\NahimicService.exe", False), ("SmartConnect.exe", r"C:\Users\x\AppData\SmartConnect.exe", False),
    ("svchost.exe", r"C:/Windows//System32/svchost.exe", True), ("SmartConnect.exe", r"C:\Windows\..\Users\x\SmartConnect.exe", False), ("SmartConnect.exe", r"C:\Program Files\Lenovo\other.exe", False)])
def test_where_a_program_belongs(name, path, home):
    assert owners().at_home(name, path) is home


def test_a_folder_that_this_pc_does_not_have_is_no_home():
    assert not owners(env={"SystemRoot": r"C:\Windows"}).at_home("x.exe", r"%ProgramFiles%\x.exe") and owners(env={"systemroot": r"D:\Win"}).at_home("svchost.exe", r"D:\Win\System32\svchost.exe")


def test_the_judgement():
    spool = [("Spooler", 10)]
    assert owners(spool, {"Spooler": SPOOLER}).judge("spoolsv.exe", "10") == ("ok", r"C:\Windows\System32\spoolsv.exe")
    assert owners(spool, {"Spooler": SPOOLER}, {11: r"C:\Users\x\spoolsv.exe"}).judge("spoolsv.exe", "11") == ("wrong", r"C:\Users\x\spoolsv.exe")
    o = owners(spool, {"Spooler": SPOOLER})
    assert o.judge("svchost.exe", "12") == ("no service", "") and len(o.calls) == 2         # looked again: a service may just have started
    assert owners(spool, {"Spooler": SPOOLER}, {12: PermissionError()}).judge("svchost.exe", "12") == ("no service", "")
    assert owners(spool, {"Spooler": SPOOLER}, {12: ProcessLookupError()}).judge("svchost.exe", "12") == ("unknown", "")      # it has ended
    assert owners(spool, {"Spooler": SPOOLER}).judge("wininit.exe", "12") == ("unknown", "")                                 # never a service, and hidden
    assert owners(spool).judge("spoolsv.exe", "10") == ("unknown", "")                       # a service without a readable file
    assert owners(PermissionError()).judge("svchost.exe", "12") == ("unknown", "")           # no answer is no finding


def test_a_service_that_started_a_moment_ago_is_one():
    lists = iter([[("a", 1)], [("a", 1), ("new", 12)]])
    o = Owners(lambda: next(lists), lambda name: r"C:\Windows\System32\svchost.exe -k", lambda pid: None, ENV)
    assert o.judge("svchost.exe", 12) == ("unknown", "")


def test_the_genuine_service():
    assert owners([("Spooler", 10)], {"Spooler": SPOOLER}).genuine_service("spoolsv.exe")
    assert not owners([("Spooler", 10)], {"Spooler": r"C:\x\spoolsv.exe"}).genuine_service("spoolsv.exe")
    assert not owners([("Spooler", 10), ("Fake", 11)], {"Spooler": SPOOLER, "Fake": r"C:\x\spoolsv.exe"}).genuine_service("spoolsv.exe")
    assert owners([("Spooler", 10), ("Other", 11)], {"Spooler": SPOOLER, "Other": r"C:\x\myspoolsv.exe"}).genuine_service("spoolsv.exe")
    assert not owners([("a", 1)], {"a": r"C:\Windows\System32\xspoolsv.exe"}).genuine_service("spoolsv.exe") and not owners(OSError()).genuine_service("spoolsv.exe")


@pytest.mark.real_windows
@pytest.mark.skipif(os.name != "nt", reason="only Windows")
def test_on_this_windows():
    o = Owners()
    hosts = [pid for pid, files in o.services().items() if any(f.lower().endswith(r"\svchost.exe") for f in files)]
    assert len(o.services()) > 20 and len(hosts) > 5 and all(o.judge("svchost.exe", pid)[0] == "ok" for pid in hosts)
    assert o.file(os.getpid()).lower().endswith(("python.exe", "pythonw.exe")) and o.judge("svchost.exe", os.getpid())[0] == "wrong"
    with pytest.raises(ProcessLookupError):
        port_owner._process_file(0x7FFFFFF0)
