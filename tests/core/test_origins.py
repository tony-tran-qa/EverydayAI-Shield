"""Where does a program come from. The first case is a real one: a helper of a mouse maker that nobody had installed, found on a card on 2026-12-25."""
import codecs
import struct
import sys
import types
from datetime import datetime, timedelta, timezone

import pytest

import origins as o

ENV = {"ProgramFiles": "C:\\Program Files", "ProgramFiles(x86)": "C:\\Program Files (x86)", "SystemRoot": "C:\\Windows"}
EXE = "C:\\Program Files\\LogiDownloadAssistant\\bin\\logi_download_assistant.exe"
MADE = datetime(2026, 7, 15, 12, 30, 40).astimezone()
UPDATES = [(MADE - timedelta(seconds=1), "Logitech - SoftwareComponent - 2.0.529.0"), (datetime(2026, 6, 30, 21, 7).astimezone(), "Logitech Extension Driver Update (2.0.998.0)"),
           (datetime(2026, 3, 21, 15, 49).astimezone(), "Logitech - HIDClass - 1.10.80.0"), (MADE - timedelta(seconds=30), "Security Intelligence Update for Defender")]
APP = {"name": "Logi Download Assistant", "version": "2.0.529", "publisher": "Logitech", "folder": "C:\\Program Files\\LogiDownloadAssistant"}


def program(**more):
    return o.Program(**{"path": EXE, "made": (MADE,), "company": "Logitech, Inc.", "product": "Logi Download Assistant", "version": "2.0.529.0", "signature": "NotSigned", "sha256": "ab" * 32, "updates": UPDATES,
                        "installed": [APP], "opened": (0, None), **more})


def test_the_helper_nobody_installed():
    assert [line for source in o.SOURCES if source is not o.where for line in source(program())] == [
        "Who made it: it says Logitech, Inc. (Logi Download Assistant 2.0.529.0), but it has no signature, so nobody confirms that",
        "How it came here: with Windows Update on 2026-07-15 12:30 (Logitech - SoftwareComponent - 2.0.529.0). It was probably not installed by hand",
        "It belongs to the installed program Logi Download Assistant 2.0.529 of Logitech. It can be removed in Settings, Apps, Installed apps",
        "Why: Windows Update installed a driver of this maker for a mouse, a keyboard or their receiver on 2026-03-21 15:49. Such a device was probably connected then",
        "Opened by you: Windows has no note of it",
        "Is it a known file: look for its fingerprint on virustotal.com. Shield sends nothing. SHA-256 " + "ab" * 32]


@pytest.mark.parametrize("change, words", [
    ({"company": "Other Firm"}, "not with Windows Update. It was put here on 2026-07-15 12:30"), ({"company": ""}, "not with Windows Update"), ({"company": "Logi"}, "not with Windows Update"),
    ({"made": (MADE + timedelta(minutes=11),)}, "not with Windows Update"), ({"made": (MADE + timedelta(minutes=9),)}, "with Windows Update on 2026-07-15 12:30"), ({"made": (MADE + timedelta(days=9), MADE)}, "with Windows Update on"),
    ({"made": ()}, "not known"), ({"updates": None}, "Windows did not say what it installed"), ({"updates": []}, "not with Windows Update")])
def test_windows_update_is_named_only_when_the_time_and_the_maker_fit(change, words):
    assert o.how(program(**change, installed=[]))[0].startswith("How it came here: " + words) and len(o.how(program(**change, installed=[]))) == 1


def test_the_nearest_update_is_named():
    two = [(MADE - timedelta(minutes=8), "Logitech - old"), (MADE + timedelta(minutes=1), "LOGITECH - new"), (MADE + timedelta(minutes=5), "Logitech - later")]
    assert "(LOGITECH - new)" in o.how(program(updates=two))[0]


@pytest.mark.parametrize("folder, mine", [("C:\\Program Files\\LogiDownloadAssistant\\", True), ("c:/program files/logidownloadassistant", True), ("C:\\Program Files\\Logi", False), ("C:\\", False), ("", False), ("D:\\Program Files\\LogiDownloadAssistant", False)])
def test_which_installed_program_it_belongs_to(folder, mine):
    assert (len(o.how(program(installed=[{**APP, "folder": folder, "version": "", "publisher": ""}]))) == 2) is mine


@pytest.mark.parametrize("title, kind", [("Logitech - Mouse - 1", "a mouse"), ("Logitech - Bluetooth - 1", "a Bluetooth device"), ("Logitech - Net - 1", "a network device"), ("Logitech - Image - 1", "a camera or scanner"), ("Logitech Extension", ""), ("Logitech planetary tool", ""), ("Dell - Mouse - 1", "")])
def test_which_device_brought_it(title, kind):
    said = o.why(program(updates=[(MADE, title)]))
    assert (f"for {kind} on" in said[0]) if kind else said == []
    assert o.why(program(company="")) == [] == o.why(program(updates=None))


def test_the_first_driver_counts():
    assert "for a mouse on 2026-07-15" in o.why(program(updates=[(MADE + timedelta(days=1), "Logitech - Net"), (MADE, "Logitech - Mouse")]))[0]


@pytest.mark.parametrize("signature, words", [("NotSigned", "has no signature"), ("HashMismatch", "Do not trust it"), ("NotTrusted", "could not be confirmed"), ("", "could not be confirmed")])
def test_what_is_said_about_the_signature(signature, words):
    assert words in o.who(program(signature=signature))[0] and "it says nothing, but" in o.who(program(company="", product="", version=""))[0]


@pytest.mark.parametrize("path, safe", [(EXE, True), ("C:\\Program Files (x86)\\x\\a.exe", True), ("c:\\windows\\a.exe", True), ("C:\\Users\\x\\AppData\\Local\\a.exe", False), ("C:\\Program Files Fake\\a.exe", False), ("C:\\Program Files\\..\\Users\\a.exe", False)])
def test_a_folder_that_every_program_can_write_to_is_named(path, safe):
    assert (o.where(program(path=path), ENV) == []) is safe and o.where(program(path=path), {}) != []


def test_how_often_it_was_opened():
    assert o.used(program(opened=(3, MADE))) == ["Opened by you: 3 time(s), last on 2026-07-15 12:30"] and o.used(program(opened=(2, None))) == ["Opened by you: 2 time(s)"] and o.used(program(opened=None)) == [] and o.known(program(sha256="")) == []


def test_small_words_and_the_limits():
    assert [program(company=c).maker for c in ("The Firm", "HP Inc.", "IBM", "", "(c) X", "ÉTÉ SA")] == ["", "", "ibm", "", "", "été"]
    assert "with Windows Update on" in o.how(program(made=(MADE - timedelta(seconds=1) + o.SAME_TIME,)))[0] and "not with" in o.how(program(made=(MADE + o.SAME_TIME,)))[0]
    assert o.how(program(installed=[{**APP, "version": "", "publisher": ""}]))[1] == "It belongs to the installed program Logi Download Assistant. It can be removed in Settings, Apps, Installed apps"


# ---- reading what Windows says

class Registry:
    """A stand-in for winreg: {path: {"keys": [...], "values": {...}}}. A key in `closed` cannot be opened."""
    HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, KEY_READ, KEY_WOW64_64KEY, KEY_WOW64_32KEY = "HKLM", "HKCU", 1, 256, 512

    def __init__(self, **tree):
        self.tree, self.closed = tree, set()

    def OpenKey(self, top, name, _zero=0, access=1):                               # noqa: N802
        place = f"{top.place}\\{name}" if hasattr(top, "place") else f"{top}{'32' if access & 512 else ''}:{name.rsplit(chr(92), 1)[-1]}"
        if place not in self.tree["at"] or place in self.closed:
            raise PermissionError(place)
        import contextlib
        return contextlib.nullcontext(types.SimpleNamespace(place=place, **self.tree["at"][place]))

    def QueryInfoKey(self, key):                                                   # noqa: N802
        return len(getattr(key, "keys", [])), len(getattr(key, "values", {})), 0

    def EnumKey(self, key, n):                                                     # noqa: N802
        return key.keys[n]

    def EnumValue(self, key, n):                                                   # noqa: N802
        return (*list(key.values.items())[n], 1)

    def QueryValueEx(self, key, name):                                             # noqa: N802
        if name not in key.values:
            raise FileNotFoundError
        return key.values[name], 1


def test_every_list_of_installed_programs_is_read_and_one_closed_entry_hides_no_other(monkeypatch):
    app = lambda name: {"values": {"DisplayName": name, "InstallLocation": f"C:\\{name}"}}                          # noqa: E731
    reg = Registry(at={"HKLM:Uninstall": {"keys": ["a", "b", "c", "d"]}, "HKLM:Uninstall\\a": app("A"), "HKLM:Uninstall\\b": app("B"), "HKLM:Uninstall\\c": {"values": {}}, "HKLM:Uninstall\\d": app("D"),
                       "HKLM32:Uninstall": {"keys": ["e"]}, "HKLM32:Uninstall\\e": app("E"), "HKCU:Uninstall": {"keys": ["f"]}, "HKCU:Uninstall\\f": app("F")})
    reg.closed = {"HKLM:Uninstall\\a"}
    monkeypatch.setitem(sys.modules, "winreg", reg)
    assert [x["name"] for x in o.installed_programs()] == ["B", "D", "E", "F"]
    reg.closed = {"HKLM32:Uninstall"}
    assert [x["name"] for x in o.installed_programs()] == ["A", "B", "D", "F"]


def test_every_list_of_opened_programs_is_read(monkeypatch):
    one, two = entry("C:\\a.exe", 1), entry("C:\\b.exe", 2)
    reg = Registry(at={"HKCU:UserAssist": {"keys": ["x", "y", "z"]}, "HKCU:UserAssist\\x\\Count": {"values": dict([one])}, "HKCU:UserAssist\\z\\Count": {"values": dict([two, one])}})
    monkeypatch.setitem(sys.modules, "winreg", reg)
    assert o.opened_list() == {"c:\\a.exe": (1, None), "c:\\b.exe": (2, None)}
    reg.tree["at"] = {"HKCU:UserAssist": {"keys": []}}
    assert o.opened_list() is None                                                 # an empty list says nothing about a program
    reg.tree["at"] = {}
    assert o.opened_list() is None
    monkeypatch.setitem(sys.modules, "winreg", None)
    assert o.opened_list() is None and o.installed_programs() == []


def entry(path, count, when=None, size=72):
    data = bytearray(size)
    struct.pack_into("<i", data, 4, count)
    if when:
        struct.pack_into("<q", data, 60, int((when.timestamp() + 11644473600) * 1e7))
    return codecs.encode(path, "rot13"), bytes(data)


def test_the_list_of_opened_programs():
    rows = [entry("{6D809377-6AF0-444B-8957-A3773F02200E}\\LogiDownloadAssistant\\bin\\logi_download_assistant.exe", 2, MADE), entry("C:\\Tools\\X.exe", 5), entry("Microsoft.App", 9), ("odd", "text"), entry("C:\\short.exe", 1)[:1] + (b"123",)]
    assert o.read_opened(rows, ENV) == {EXE.lower(): (2, MADE), "c:\\tools\\x.exe": (5, None)}
    name, data = entry("C:\\far.exe", 1)
    assert o.read_opened([(name, data[:60] + b"\xff" * 7 + b"\x7f" + data[68:])], ENV) == {"c:\\far.exe": (1, None)}


@pytest.mark.parametrize("values, folder", [
    ({"InstallLocation": '"C:\\A\\"'}, "C:\\A\\"), ({"UninstallString": '"C:\\B\\Uninstall.exe" /x'}, "C:\\B"), ({"UninstallString": "C:\\B\\un.exe"}, "C:\\B"), ({"UninstallString": "MsiExec.exe /X{1}", "DisplayIcon": "C:\\D\\a.ico,0"}, "C:\\D"),
    ({"UninstallString": "C:\\Windows\\un.exe"}, None), ({"UninstallString": "C:\\ProgramData\\Package Cache\\{1}\\x.exe"}, None), ({}, None)])
def test_the_folder_of_an_installed_program(values, folder):
    def read(name, values={"DisplayName": "Tool", "DisplayVersion": 7, "Publisher": None, **values}):
        if name not in values:
            raise FileNotFoundError
        return values[name]
    assert o._installed(read) == ({"name": "Tool", "version": "7", "publisher": "", "folder": folder} if folder else None)
    assert o._installed(lambda name: {"InstallLocation": "C:\\A"}.get(name)) is None


def test_the_times_of_windows_update_are_in_utc():
    got = o.update_list([{"at": "2026-07-15T16:30:39", "title": "x" * 300}, {"at": "soon", "title": "y"}, {"title": "z"}, 5])
    assert got == [(datetime(2026, 7, 15, 16, 30, 39, tzinfo=timezone.utc), "x" * 200)] and got[0][0].tzinfo and o.update_list(None) is None and o.update_list([]) == []


def test_windows_is_asked_with_a_fixed_text(monkeypatch):
    seen = {}
    monkeypatch.setenv("PSModulePath", "x")
    monkeypatch.setattr(o, "run_hidden", lambda cmd, **k: seen.update(k, cmd=cmd) or types.SimpleNamespace(stdout='note {"files": [], "updates": null}'))
    assert o.ask_windows(["C:\\a.exe", "C:\\b\nc.exe", "C:\\d'; x.exe"]) == {"files": [], "updates": None}
    assert seen["cmd"][-1] == o.SCRIPT and seen["env"]["SHIELD_PATHS"] == "C:\\a.exe\nC:\\d'; x.exe" and not [k for k in seen["env"] if k.upper() == "PSMODULEPATH"] and seen["timeout"] == 30

    def broken(*a, **k):
        raise OSError
    monkeypatch.setattr(o, "run_hidden", broken)
    assert o.ask_windows([]) == {}


# ---- all together

@pytest.fixture
def pc(monkeypatch):
    """A PC with files (`pc.files`: path -> size). `pc.said`: the answer of Windows, `pc.asked`: how often."""
    pc = types.SimpleNamespace(files={EXE: 1}, asked=[], said={"files": [{"path": EXE, "company": "Logitech,\n Inc.", "product": "Logi Download Assistant", "version": None}], "updates": [{"at": "2026-07-15T16:30:39", "title": "Logitech - x"}]})

    def stat(path):
        if path not in pc.files:
            raise FileNotFoundError
        return types.SimpleNamespace(st_size=pc.files[path], st_mtime_ns=1)
    monkeypatch.setattr(o.os, "stat", stat)
    monkeypatch.setattr(o, "_born", lambda _p: [datetime(2026, 7, 15, 16, 30, 40, tzinfo=timezone.utc).astimezone()])
    monkeypatch.setattr(o, "_fingerprint", lambda _p: "f" * 64)
    pc.origins = o.Origins(lambda paths: pc.asked.append(paths) or pc.said, lambda: [APP], lambda: {EXE.lower(): (1, None)}, lambda paths: {p: ("NotSigned", "") for p in paths})
    return pc


def test_it_is_asked_once_until_the_file_changes(pc):
    first = pc.origins.lines([EXE, EXE, "", "relative.exe", "C:\\gone.exe"])
    assert set(first) == {EXE, "C:\\gone.exe"} and first["C:\\gone.exe"] == ["The program is not there any more: only its entry was left behind"]
    assert first[EXE][0] == "Who made it: it says Logitech, Inc. (Logi Download Assistant), but it has no signature, so nobody confirms that" and "with Windows Update" in first[EXE][1] and "Opened by you: 1 time(s)" in first[EXE] and "f" * 64 in first[EXE][-1]
    assert pc.origins.lines([EXE]) == {EXE: first[EXE]} and pc.asked == [[EXE]]
    pc.files[EXE] = 2
    assert pc.origins.lines([EXE]) and len(pc.asked) == 2


@pytest.mark.parametrize("said", [{}, {"files": None, "updates": None}, {"files": [], "updates": []}, {"files": [5, {"path": "other"}], "updates": []}])
def test_half_an_answer_is_shown_and_asked_for_again(pc, said):
    pc.said = said
    assert pc.origins.lines([EXE])[EXE][0].startswith("Who made it: it says nothing") and pc.origins.lines([EXE]) and len(pc.asked) == 2


def test_not_more_than_a_few_at_once_and_nothing_for_nothing(pc, monkeypatch):
    pc.files = {f"C:\\{n}.exe": 1 for n in range(30)}
    assert len(pc.origins.lines(list(pc.files))) == o.MAX_PROGRAMS and pc.origins.lines([]) == {} and len(pc.asked) == 1
    monkeypatch.setattr(o, "SHARED", pc.origins)
    assert o.under(["C:\\none.exe"]) == {"C:\\none.exe": ["      The program is not there any more: only its entry was left behind"]}


def test_the_fingerprint_of_a_file(tmp_path, monkeypatch):
    (tmp_path / "x").write_bytes(b"abc")
    assert o._fingerprint(str(tmp_path / "x")).startswith("ba7816bf") and o._fingerprint(str(tmp_path / "none")) == ""
    assert len(o._born(str(tmp_path / "x"))) == 2 and all(t.tzinfo for t in o._born(str(tmp_path / "x")))
    monkeypatch.setattr(o, "MAX_HASH", 2)
    assert o._fingerprint(str(tmp_path / "x")) == ""


@pytest.mark.real_windows
@pytest.mark.skipif(o.os.name != "nt", reason="only Windows")
def test_the_lists_of_this_pc_can_be_read():
    assert all(set(x) == {"name", "version", "publisher", "folder"} for x in o.installed_programs()) and (o.opened_list() is None or isinstance(o.opened_list(), dict))
