"""ai_login_files and file_access: which other accounts can open the files where AI tools keep their sign-in."""
import builtins
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

import file_access as fa

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_ai_login_files", ROOT / "checks" / "check_ai_login_files.py")
lf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lf)

ME, OTHER = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"
MINE = f"O:{ME}D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;{ME})"


# ---- file_access

@pytest.mark.parametrize("text, expected", [
    (MINE, []),
    (MINE.replace(f"O:{ME}", "O:BAG:SY"), []),
    (MINE + "(A;;FR;;;WD)", [("WD", "read")]),
    (MINE + "(A;;0x1200a9;;;BU)", [("BU", "read")]),
    (MINE + "(A;;0x80000000;;;BU)", [("BU", "read")]),
    (MINE + "(A;;GA;;;AU)", [("AU", "read and change")]),
    (MINE + "(A;;FW;;;AU)", [("AU", "change")]),
    (MINE + "(A;;SDRC;;;AU)", [("AU", "change")]),
    (MINE + "(A;;WD;;;AU)", [("AU", "change")]),
    (MINE + "(A;;FX;;;BU)", []),
    (MINE + "(A;;RC;;;BU)", []),
    (MINE + "(A;OICIIO;FA;;;BU)", []),
    (MINE + "(A;OICI;FA;;;BU)", [("BU", "read and change")]),
    (MINE + f"(A;;FR;;;{OTHER})", [(OTHER, "read")]),
    (MINE + "(A;;FR;;;S-1-15-2-7)(A;;FR;;;AC)(A;;FR;;;S-1-5-5-0-99)", []),
    (f"O:{ME}D:(D;;FR;;;BU)(A;;FR;;;BU)", []),
    (f"O:{ME}D:(D;;FA;;;WD)(A;;FR;;;BU)", []),
    (f"O:{ME}D:(A;;FR;;;BU)(D;;FR;;;BU)", [("BU", "read")]),
    (f"O:{ME}D:(D;;FWSDWDWO;;;BU)(A;;FA;;;BU)", [("BU", "read")]),
    (MINE + '(XA;;FR;;;BU;(@User.x == "(a)"))(A;;FR;;;AU)', [("BU", "read"), ("AU", "read")]),
    (MINE + "(AU;;FR;;;WD)", []),
    (MINE.replace(f"O:{ME}", f"O:{OTHER}"), [(OTHER, "own")]),
    (f"O:{ME}D:NO_ACCESS_CONTROL", [("WD", "read and change")]),
    (f"O:{ME}", [("WD", "read and change")]),
    (f"O:{ME}D:P", []),
])
def test_who_else_can_open_a_file(text, expected):
    assert fa.others(text, ME) == expected


def test_two_entries_of_one_account_are_one_answer():
    assert fa.others(MINE + "(A;;FR;;;BU)(A;;FW;;;BU)", ME) == [("BU", "read and change")]


def test_an_unknown_form_is_an_error_not_a_pass():
    with pytest.raises(ValueError):
        fa.others("nonsense", ME)


def test_names_are_plain_words():
    assert fa.name("WD") == "every account"
    assert fa.name(OTHER) == "another account or group (number 1002)"
    assert fa.name("PU") == "another account or group (PU)"


@pytest.mark.skipif(sys.platform == "win32", reason="the other half is tested there")
def test_elsewhere_it_says_so():
    with pytest.raises(OSError):
        fa.sddl("x")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows permissions")
def test_real_windows_permissions(tmp_path):
    from process_utils import run_hidden
    me = fa.user_sid()
    assert me.startswith("S-1-")
    path = tmp_path / "login.json"
    path.write_text("x", encoding="utf-8")
    run_hidden(["icacls", str(path), "/inheritance:r", "/grant:r", f"*{me}:F"], capture_output=True, timeout=30)
    assert fa.others(fa.sddl(path), me) == []
    run_hidden(["icacls", str(path), "/grant", "*S-1-1-0:R"], capture_output=True, timeout=30)
    assert fa.others(fa.sddl(path), me) == [("WD", "read")]
    run_hidden(["icacls", str(path), "/grant", "*S-1-5-32-545:M"], capture_output=True, timeout=30)
    assert sorted(fa.others(fa.sddl(path), me)) == [("BU", "read and change"), ("WD", "read")]
    with pytest.raises(FileNotFoundError):
        fa.sddl(tmp_path / "missing")


# ---- the check

class Box:
    def __init__(self, tmp, monkeypatch):
        self.home, self.perms = tmp / "home [x]", {}
        self.home.mkdir()
        self.state = tmp / "state" / "ai_login_files.json"
        for key in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
            monkeypatch.delenv(key, raising=False)
        monkeypatch.setenv("USERPROFILE", str(self.home))
        monkeypatch.setenv("APPDATA", str(self.home / "Roaming"))
        monkeypatch.setenv("LOCALAPPDATA", str(self.home / "Local"))
        monkeypatch.setattr(fa, "user_sid", lambda: ME)
        monkeypatch.setattr(fa, "sddl", self.sddl)
        self.cfg = {"state_file": str(self.state)}

    def sddl(self, path):
        got = self.perms.get(Path(path).name, MINE)
        if isinstance(got, Exception):
            raise got
        return got

    def file(self, place, text="secret-token"):
        path = self.home / place
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    @property
    def config(self):
        return {"checks": {"ai_login_files": self.cfg}}

    def run(self):
        return lf.run(self.config)


@pytest.fixture
def box(tmp_path, monkeypatch):
    return Box(tmp_path, monkeypatch)


LOGIN = ".claude/.credentials.json"
SHOWN = "%USERPROFILE%\\.claude\\.credentials.json"


def test_no_file_is_a_skip(box):
    assert box.run().status == "SKIP" and not box.state.exists()


def test_a_private_file_is_a_pass(box):
    box.file(LOGIN)
    r = box.run()
    assert (r.status, r.severity) == ("PASS", "HIGH")
    assert r.message == "1 AI login file(s): only you, Windows and administrators can open them"
    assert r.details == [f"looked at: Claude Code: {SHOWN}"]


def test_a_file_open_to_others_is_a_warning_with_the_place_and_nothing_from_inside(box):
    box.file(LOGIN)
    box.perms[".credentials.json"] = MINE + "(A;;FR;;;BU)"
    r = box.run()
    assert r.status == "WARN" and r.remediation
    assert r.details[0] == f"[~] Claude Code: {SHOWN} can be opened by every user of this PC (read)"
    assert "secret-token" not in str(r) and str(box.home) not in str(r)


def test_a_file_of_somebody_else(box):
    box.file(LOGIN)
    box.perms[".credentials.json"] = MINE.replace(f"O:{ME}", f"O:{OTHER}")
    assert "belongs to another account or group" in box.run().details[0]


def test_no_file_is_ever_opened(box, monkeypatch):
    path = box.file(LOGIN)
    real = builtins.open

    def guard(file, *a, **k):
        assert str(file) != str(path), "a login file was opened"
        return real(file, *a, **k)
    monkeypatch.setattr(builtins, "open", guard)
    monkeypatch.setattr("io.open", guard)
    assert box.run().status == "PASS"


def test_every_known_place_is_found_once(box, monkeypatch):
    places = [".claude/.credentials.json", ".claude.json", ".claude.json.backup.17", ".codex/auth.json", ".gemini/oauth_creds.json", ".continue/config.json",
              "Roaming/Claude/config.json", "Roaming/Claude/claude_desktop_config.json", "Roaming/Cursor/User/globalStorage/state.vscdb",
              "Roaming/Code/User/globalStorage/state.vscdb", "Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
              "Local/Packages/Claude_abc/LocalCache/Roaming/Claude/config.json", "Local/Packages/Claude_abc/LocalCache/Roaming/Claude/claude_desktop_config.json"]
    for place in places:
        box.file(place)
    monkeypatch.setenv("CODEX_HOME", str(box.home / ".codex"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(box.home / "elsewhere"))
    box.file("elsewhere/.credentials.json")
    details = box.run().details
    assert len(details) == len(places) + 1
    assert "looked at: Claude Code: %USERPROFILE%\\.claude.json.backup.17" in details
    assert "looked at: Claude Code: %CLAUDE_CONFIG_DIR%\\.credentials.json" in details


def test_your_own_places_and_a_folder_with_that_name(box):
    box.file("tool/login.json")
    (box.home / ".claude.json").mkdir()
    box.cfg["extra_files"] = ["%USERPROFILE%\\tool\\login.json", "%NOT_SET%\\login.json"]
    assert box.run().details == ["looked at: Your list: %USERPROFILE%\\tool\\login.json"]


@pytest.mark.parametrize("how", ["onedrive", "setting"])
def test_a_synced_folder_is_a_warning(box, monkeypatch, how):
    box.file(LOGIN)
    if how == "onedrive":
        monkeypatch.setenv("OneDrive", str(box.home))
    else:
        box.cfg["synced_folders"] = ["%USERPROFILE%\\.claude"]
    assert box.run().details[0] == f"[~] Claude Code: {SHOWN} is in a synced folder"


def test_a_folder_with_a_similar_name_is_not_the_synced_one(box):
    box.file(LOGIN)
    box.cfg["synced_folders"] = ["%USERPROFILE%\\.cla", "%NOT_SET%"]
    assert box.run().status == "PASS"


def test_a_place_whose_name_is_not_set_is_no_place():
    assert lf.expand("%NOT_SET%\\login.json", {"OTHER": "x"}) == ""
    assert lf.expand("%tool%\\login.json", {"TOOL": "a[b]"}) == os.path.join("a[[]b]", "login.json")


def test_a_network_drive():
    cfg = {"synced_folders": []}
    assert lf.leaves_pc("\\\\server\\share\\x.json", cfg, {}) == "is on a network drive"
    assert lf.leaves_pc("\\\\?\\C:\\x.json", cfg, {}) == ""


def test_acknowledge_lasts_as_long_as_the_problem(box):
    box.file(LOGIN)
    box.perms[".credentials.json"] = MINE + "(A;;FR;;;BU)"
    assert len(lf.acknowledge(box.config)) == 1 and lf.acknowledge(box.config) == []
    r = box.run()
    assert r.status == "PASS" and "1 acknowledged" in r.message and r.details[0].startswith("acknowledged: ")
    box.perms[".credentials.json"] += "(A;;FR;;;WD)"
    r = box.run()
    assert r.status == "WARN" and "every account" in r.details[0] and len([d for d in r.details if d.startswith("[~]")]) == 1
    box.perms.clear()
    assert box.run().message.endswith("can open them")
    box.perms[".credentials.json"] = MINE + "(A;;FR;;;BU)"
    assert box.run().status == "WARN"


def test_permissions_that_cannot_be_read_are_not_a_pass(box):
    box.file(LOGIN)
    box.perms[".credentials.json"] = MINE + "(A;;FR;;;BU)"
    lf.acknowledge(box.config)
    box.perms[".credentials.json"] = PermissionError("x")
    r = box.run()
    assert r.status == "ERROR" and r.message.startswith("The permissions of 1 of 1") and "PermissionError" in r.details[0]
    assert json.loads(box.state.read_text())["acknowledged"], "an unreadable file must not end the acknowledgement"
    box.perms[".credentials.json"] = "nonsense"
    assert box.run().status == "ERROR"
    box.file(".claude.json")
    box.perms[".claude.json"] = MINE + "(A;;FR;;;BU)"
    r = box.run()
    assert r.status == "WARN" and any(d.startswith("not checked: ") for d in r.details)


def test_a_file_that_goes_away_meanwhile(box):
    box.file(LOGIN)
    box.perms[".credentials.json"] = FileNotFoundError("x")
    assert box.run().status == "PASS"


def test_no_account_is_an_error(box, monkeypatch):
    box.file(LOGIN)

    def fail():
        raise OSError("x")
    monkeypatch.setattr(fa, "user_sid", fail)
    assert box.run().status == "ERROR"


@pytest.mark.parametrize("text", ["{broken", "[]", "{}", '{"acknowledged": 5}'])
def test_a_damaged_memory_is_kept_aside(box, text):
    box.file(LOGIN)
    box.state.parent.mkdir()
    box.state.write_text(text, encoding="utf-8")
    assert box.run().status == "PASS"
    assert not box.state.exists() and len(list(box.state.parent.glob("*.bad-*"))) == 1


def test_the_severity_comes_from_the_settings(box):
    box.cfg["severity"] = "LOW"
    assert box.run().severity == "LOW"


def test_a_relative_memory_file_stands_in_the_shield_folder():
    assert lf._state(lf.DEFAULTS) == ROOT / "history" / "ai_login_files.json"
