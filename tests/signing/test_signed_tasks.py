"""Scheduled tasks of your own: what is behind them, and your signature for exactly that. Windows is a stand-in; nothing here reads this PC's tasks."""
import os
from types import SimpleNamespace

import pytest

import publishers
import task_facts as tf
from own_signature import book as bk
from tests.support import signing_stand_in as hand
from tests.support import load_check
from tests.support.signing import ask, press

sp = load_check("suspicious_processes")

HEAD = '<?xml version="1.0" encoding="UTF-16"?>\r\n<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'


def xml(*actions, user="S-1-5-21-1", level="LeastPrivilege", other=""):
    body = "".join("<Exec>" + "".join(f"<{k}>{v}</{k}>" for k, v in a.items()) + "</Exec>" for a in actions)
    return f"{HEAD}<Triggers>{other}</Triggers><Principals><Principal id='A'><UserId>{user}</UserId><RunLevel>{level}</RunLevel></Principal></Principals><Actions Context='A'>{body}</Actions></Task>"


@pytest.fixture
def drive(tmp_path, monkeypatch):
    """Files under C:\\Mine for the code, in a temporary folder in truth: the same on Windows and elsewhere."""
    class Files:
        def __call__(self, name, text="", when=1_770_000_000):
            data = text if isinstance(text, bytes) else text.encode("utf-8")
            (tmp_path / name.replace("\\", "_").replace(":", "").lower()).write_bytes(data)
            os.utime(tmp_path / name.replace("\\", "_").replace(":", "").lower(), (when, when))
            return name
    where = lambda p: tmp_path / str(p).replace("/", "\\").replace("\\", "_").replace(":", "").lower()
    monkeypatch.setattr(tf, "open", lambda p, mode: open(where(p), mode), raising=False)
    monkeypatch.setattr(tf, "os", SimpleNamespace(stat=lambda p: os.stat(where(p)), environ={"SystemRoot": "C:\\Windows", "ProgramFiles": "C:\\Program Files", "HOMEDIR": "C:\\Mine"}, name="posix",
                                                  path=__import__("ntpath")))
    return Files()


def look(*actions, name="\\Mine", **more):
    return tf.look(name, lambda _n: xml(*actions, **more))


# ---- what is behind a task

def test_a_script_behind_a_script_is_found(drive):
    drive("C:\\Mine\\a.vbs", 'sh.Run "powershell -File ""C:\\Mine\\b.ps1""", 0')
    drive("C:\\Mine\\b.ps1", "Get-Date")
    t = look({"Command": "wscript.exe", "Arguments": '"C:\\Mine\\a.vbs"'})
    assert t.problem == "" and t.runs == ('wscript.exe "C:\\Mine\\a.vbs"',)
    assert [p for p, _w in t.files] == ["c:\\mine\\a.vbs", "c:\\mine\\b.ps1"] and t.files[0][1].startswith("2026-02-0")
    assert set(t.things) == {"\\Mine", "\\Mine > c:\\mine\\a.vbs", "\\Mine > c:\\mine\\b.ps1"} and all(bk.SHA.fullmatch(v) for v in t.things.values())
    assert t.things["\\Mine > c:\\mine\\b.ps1"] == bk.digest(b"Get-Date")


@pytest.mark.parametrize("text, found", [
    ("& 'C:\\Mine\\b.ps1'", ["c:\\mine\\b.ps1"]), ("& \"$PSScriptRoot\\b.ps1\"", ["c:\\mine\\b.ps1"]), ("& ${PSScriptRoot}\\b.ps1", ["c:\\mine\\b.ps1"]),
    ("& \"$env:HOMEDIR\\b.ps1\"", ["c:\\mine\\b.ps1"]), ("%HOMEDIR%\\b.ps1", ["c:\\mine\\b.ps1"]), ("%~dp0b.cmd", ["c:\\mine\\b.cmd"]), ("C:/Mine/b.py", ["c:\\mine\\b.py"]),
    ("C:\\Mine\\b.ps1 C:\\Mine\\c.py", ["c:\\mine\\b.ps1", "c:\\mine\\c.py"]), ("C:\\Mine\\a.ps1 again", []), ("C:\\Mine\\notes.txt and more", []), ("C:\\Mine\\b.python", []),
    ("C:\\Mine\\b.ps1.bak", []), ("C:\\Windows\\System32\\x.exe", []), ("C:\\Program Files\\App\\x.exe", []), ("C:\\Windows\\x.ps1", ["c:\\windows\\x.ps1"]),
    ("C:\\Mine\\tool.exe", ["c:\\mine\\tool.exe"]), ("C:\\Windowsx\\x.exe", ["c:\\windowsx\\x.exe"])])
def test_which_files_a_script_names(drive, text, found):
    drive("C:\\Mine\\a.ps1", text)
    t = look({"Command": "powershell.exe", "Arguments": "-File C:\\Mine\\a.ps1"})
    assert t.problem == "" and [p for p, _w in t.files] == ["c:\\mine\\a.ps1", *found]


def test_a_script_in_two_byte_letters_is_read(drive):
    for data in ("\ufeffC:\\Mine\\b.ps1".encode("utf-16-le"), "\ufeffC:\\Mine\\b.ps1".encode("utf-16-be")):
        drive("C:\\Mine\\a.ps1", data)
        assert len(look({"Command": "C:\\Mine\\a.ps1"}).files) == 2


def test_a_file_that_is_not_there_counts_and_shows_when_it_comes(drive):
    before = look({"Command": "C:\\Mine\\a.cmd"})
    assert before.problem == "" and before.files == (("c:\\mine\\a.cmd", ""),) and before.things["\\Mine > c:\\mine\\a.cmd"] == tf.MISSING
    assert tf.changed(before, before.things) == [] and tf.changed(before, {}) == ["a.cmd (gone)"]
    drive("C:\\Mine\\a.cmd", "echo")
    assert tf.changed(look({"Command": "C:\\Mine\\a.cmd"}), before.things)[0].startswith("a.cmd (changed 2026-")


def test_the_folder_of_the_task_is_used_for_a_name_alone(drive):
    drive("C:\\Mine\\run.py", "x")
    assert look({"Command": "python.exe", "Arguments": "run.py", "WorkingDirectory": "%HOMEDIR%"}).files[0][0] == "c:\\mine\\run.py"
    t = look({"Command": "python.exe", "Arguments": "run.py"})
    assert t.problem == "it starts run.py without saying in which folder" and t.things == {} and t.runs == ("python.exe run.py",)


@pytest.mark.parametrize("change", [dict(user="S-1-5-18"), dict(level="HighestAvailable")])
def test_as_whom_it_runs_counts(drive, change):
    one = {"Command": "wscript.exe", "Arguments": "//B"}
    mine = look(one)
    assert mine.files == () and tf.changed(look(one, **change), mine.things) == ["the task itself: what it starts, or as whom"]
    assert tf.changed(look(one, other="<Later/>"), mine.things) == []                              # when it runs does not
    assert tf.changed(look({**one, "Arguments": "//B x"}), mine.things) and tf.changed(look({**one, "WorkingDirectory": "C:\\Else"}), mine.things)


def test_a_script_that_names_one_more_is_not_as_signed(drive):
    drive("C:\\Mine\\a.ps1", "1")
    mine = look({"Command": "C:\\Mine\\a.ps1"})
    drive("C:\\Mine\\a.ps1", "C:\\Mine\\b.ps1")
    assert [x.split(" ")[0] for x in tf.changed(look({"Command": "C:\\Mine\\a.ps1"}), mine.things)] == ["a.ps1", "b.ps1"]


def test_what_cannot_be_told_is_said(drive, monkeypatch):
    def fail(_n):
        raise OSError
    for answer in (fail, lambda _n: "no xml", lambda _n: ""):
        assert tf.look("\\X", answer) == tf.Task("\\X", problem="Windows did not say what it starts")
    handler = f"{HEAD}<Actions><ComHandler><ClassId>x</ClassId></ComHandler></Actions></Task>"
    assert "does not start a program" in tf.look("\\X", lambda _n: handler).problem and "does not start a program" in tf.look("\\X", lambda _n: f"{HEAD}</Task>").problem
    assert "both" not in tf.look("\\X", lambda _n: xml({"Command": "a.exe"}).replace("</Actions>", "<ComHandler/></Actions>")).problem
    assert "does not start" in tf.look("\\X", lambda _n: xml({"Command": "a.exe"}).replace("</Actions>", "<ComHandler/></Actions>")).problem
    assert look({"Command": "\\\\server\\share\\a.ps1"}).problem == "a.ps1 is on another computer"
    drive("C:\\Mine\\a.ps1", "12345")
    monkeypatch.setattr(tf, "MAX_READ", 5)
    assert look({"Command": "C:\\Mine\\a.ps1"}).problem == ""
    monkeypatch.setattr(tf, "MAX_READ", 4)
    assert look({"Command": "C:\\Mine\\a.ps1"}).problem == "a.ps1 is too big to look at"
    drive("C:\\Mine\\a.exe", "12345")
    assert look({"Command": "C:\\Mine\\a.exe"}).problem == ""
    monkeypatch.setattr(tf, "MAX_HASH", 4)
    assert look({"Command": "C:\\Mine\\a.exe"}).problem == "a.exe is too big to look at"


def test_a_command_that_hides_what_it_runs_cannot_be_signed(drive):
    drive("C:\\Mine\\a.txt", "MsgBox 1"), drive("C:\\Mine\\a.vbs", "x"), drive("C:\\Mine\\my a.vbs", "x")
    problem = lambda command, args, **more: look({"Command": command, "Arguments": args, **more}).problem
    assert "does not say that it is a script" in problem("wscript.exe", "//E:vbscript C:\\Mine\\a.vbs") and "does not say" in problem("wscript.exe", "C:\\Mine\\a.txt")
    assert "does not say" in problem("python.exe", '"C:\\Mine\\a.txt" now')
    assert problem("wscript.exe", 'C:\\Mine\\a.vbs "C:\\Mine\\a.txt"') == "" and problem("tool.exe", "C:\\Mine\\not there.txt") == ""
    assert "where the name of a file" in problem("cmd.exe", "/c C:\\Mine\\a.txt a.vbs") and "where the name of a file" in problem("cmd.exe", '"C:\\Mine\\no such.vbs"')
    assert problem("wscript.exe", '"C:\\Mine\\my a.vbs"') == ""


def test_a_program_is_hashed_and_not_read_for_names(drive):
    drive("C:\\Mine\\a.exe", "C:\\Mine\\b.ps1")
    assert [p for p, _w in look({"Command": "C:\\Mine\\a.exe"}).files] == ["c:\\mine\\a.exe"]


def test_not_more_files_than_the_limit(drive, monkeypatch):
    drive("C:\\Mine\\a.ps1", "C:\\Mine\\b.ps1 C:\\Mine\\c.ps1")
    monkeypatch.setattr(tf, "MAX_FILES", 3)
    assert look({"Command": "C:\\Mine\\a.ps1"}).problem == ""
    monkeypatch.setattr(tf, "MAX_FILES", 2)
    assert look({"Command": "C:\\Mine\\a.ps1"}).problem == "more than 2 files are behind it"


def test_a_file_that_cannot_be_read(drive, monkeypatch):
    def locked(*_a):
        raise PermissionError
    monkeypatch.setattr(tf, "open", locked, raising=False)
    assert look({"Command": "C:\\Mine\\a.ps1"}).problem == "a.ps1 could not be read"


def test_windows_is_asked_for_one_task(monkeypatch):
    asked = []
    text = xml({"Command": "a.exe"})
    for data in (text.encode("utf-8"), text.encode("utf-16")):
        monkeypatch.setattr(tf, "run_hidden", lambda cmd, data=data, **k: asked.append(cmd) or SimpleNamespace(returncode=0, stdout=data))
        assert tf.look("\\One").runs == ("a.exe",) and asked[-1] == ["schtasks", "/query", "/tn", "\\One", "/xml"]
    monkeypatch.setattr(tf, "run_hidden", lambda cmd, **k: SimpleNamespace(returncode=1, stdout=text.encode()))
    assert tf.look("\\One").problem


# ---- the card

ALLOW = [{"name_prefix": "\\Mine", "command_contains": "C:\\Mine\\"}]
CONFIG = {"checks": {"suspicious_processes": {"severity": "HIGH", "allowed_tasks": ALLOW}}}
A, B, BACKUP = ("\\MineA", "wscript.exe C:\\Mine\\a.vbs"), ("\\MineB", "wscript.exe C:\\Mine\\b.vbs"), ("\\Backup", "C:\\Tools\\backup.exe")


@pytest.fixture
def pc(tmp_path, monkeypatch, drive):
    class Pc:
        hello, tasks = hand.StandIn(), [A, B, BACKUP]
    box = Pc()
    box.book, box.file = bk.Book(tmp_path / "home" / "signatures", box.hello), drive
    box.book.new_key()
    drive("C:\\Mine\\a.vbs", "one"), drive("C:\\Mine\\b.vbs", "two")
    commands = lambda name: next(c for n, c in box.tasks if n == name).partition(" ")
    monkeypatch.setattr(sp, "_book", lambda: box.book)
    monkeypatch.setattr(tf, "_ask", lambda name: xml({"Command": commands(name)[0], "Arguments": commands(name)[2]}))
    monkeypatch.setattr(sp, "get_powershell_command_lines", lambda: [])
    monkeypatch.setattr("process_utils.run_program", lambda cmd, **k: SimpleNamespace(returncode=0, stderr="", stdout="".join(f"TaskName:   {n}\nTask To Run:   {c}\n" for n, c in box.tasks) if cmd[0] == "schtasks" else ""))
    return box


def sign(*names):
    choices = dict(ask(sp, CONFIG))
    return press(sp, CONFIG, list(names or choices))


def test_the_whole_way(pc):
    r = sp.run(CONFIG)
    assert r.status == "PASS" and [d for d in r.details if "Mine" in d] == ["Allowed scheduled task (config): \\MineA", "Allowed scheduled task (config): \\MineB"]
    choices = ask(sp, CONFIG)
    assert [n for n, _q in choices] == ["\\MineA", "\\MineB"] and "by its name and folder only" in choices[0][1] and "c:\\mine\\a.vbs  (changed 2026-" in choices[0][1]
    assert press(sp, CONFIG, ["\\MineA", "\\MineB"]) == (True, ["S-0001: These scheduled tasks are mine, with the scripts behind them as they are now: \\MineA, \\MineB."])
    assert pc.hello.asked.count("sign") == 1 and pc.book.check()[0][0].text.endswith(": \\MineA, \\MineB")
    r = sp.run(CONFIG)
    assert r.status == "PASS" and [d for d in r.details if "Mine" in d] == ["2 scheduled task(s) are exactly as you signed them, with every script behind them: \\MineA, \\MineB"]
    assert ask(sp, CONFIG) == []


def test_a_changed_script_is_named_until_it_is_signed_again(pc):
    sign()
    pc.file("C:\\Mine\\a.vbs", "another")
    r = sp.run(CONFIG)
    assert r.status == "WARN" and r.message == "1 scheduled task(s) are not as you signed them" and sp.ACTION in r.remediation
    line, = [d for d in r.details if d.startswith("[~]")]
    assert line.startswith("[~] Not as you signed it: \\MineA: a.vbs (changed 2026-") and not any("Allowed" in d for d in r.details)
    (name, question), = ask(sp, CONFIG)
    assert name == "\\MineA" and "You signed it before. Changed since then: a.vbs" in question
    assert press(sp, CONFIG, [name])[0] and sp.run(CONFIG).status == "PASS"


def test_a_changed_script_shows_also_when_the_command_no_longer_looks_risky(pc):
    sign()
    pc.tasks[0] = ("\\MineA", "C:\\Mine\\a.vbs")
    r = sp.run(CONFIG)
    assert r.status == "WARN" and any("\\MineA: the task itself" in d for d in r.details)
    assert [n for n, _q in ask(sp, {"checks": {}})] == ["\\MineA"]


def test_what_was_shown_before_the_last_time_cannot_be_signed(pc):
    ask(sp, CONFIG)
    pc.tasks[:] = [BACKUP]
    assert ask(sp, CONFIG) == [] and press(sp, CONFIG, ["\\MineA"]) == (False, ["Nothing was signed: these tasks were not shown."])


def test_a_task_with_two_triggers_is_reported_once(pc):
    pc.tasks[:] = [A, A]
    assert sp.run({"checks": {}}).message.startswith("1 ")


def test_only_the_signature_makes_a_reported_task_quiet_and_a_change_reports_it_again(pc):
    plain = {"checks": {}}
    r = sp.run(plain)
    assert r.status == "FAIL" and r.message.startswith("2 ")
    choices = ask(sp, plain)
    assert "suspicious now" in choices[0][1] and press(sp, plain, ["\\MineA"])[0]
    r = sp.run(plain)
    assert r.status == "FAIL" and r.message.startswith("1 ") and "\\MineB" in r.details[-1]
    pc.file("C:\\Mine\\a.vbs", "bad")
    r = sp.run(plain)
    assert r.message.startswith("2 ") and any("'\\MineA' runs" in d and "(not as you signed it: a.vbs (changed" in d for d in r.details) and not any(d.startswith("[~]") for d in r.details)


def test_a_book_that_is_not_in_order_makes_nothing_quiet(pc):
    sign()
    lines = pc.book.folder / bk.LINES
    lines.write_bytes(lines.read_bytes().replace(b"MineA", b"MineX"))
    assert sum("Allowed scheduled task" in d for d in sp.run(CONFIG).details) == 2
    (pc.book.folder / bk.KEYS).write_text("{", encoding="utf-8")
    assert sum("Allowed scheduled task" in d for d in sp.run(CONFIG).details) == 2 and "keys.json" in press(sp, CONFIG, [n for n, _q in ask(sp, CONFIG)])[1][0]


def test_nothing_is_signed_when_it_changed_after_it_was_shown(pc):
    ask(sp, CONFIG)
    pc.file("C:\\Mine\\b.vbs", "quick")
    ok, lines = press(sp, CONFIG, ["\\MineA", "\\MineB"])
    assert not ok and "\\MineB is not as you were shown" in lines[0] and pc.book.check() == ([], [])
    assert press(sp, CONFIG, ["\\Never shown"]) == (False, ["Nothing was signed: these tasks were not shown."])


def test_without_a_key_it_says_where_to_make_one(pc, tmp_path):
    pc.book = bk.Book(tmp_path / "new" / "signatures", pc.hello)
    ok, lines = sign()
    assert not ok and "Own Signature" in lines[0]


def test_a_task_that_windows_says_nothing_about(pc, monkeypatch):
    sign()

    def no(_name):
        raise OSError
    monkeypatch.setattr(tf, "_ask", no)
    r = sp.run(CONFIG)
    assert r.status == "WARN" and any("\\MineA: Windows did not say" in d for d in r.details) and ask(sp, CONFIG) == []


def test_it_asks_about_what_is_risky_whatever_its_name_is_and_about_nothing_else(pc):
    pc.tasks += [("\\Microsoft\\Windows\\X", "wscript.exe C:\\Windows\\x.vbs"), ("\\Other", "C:\\Windows\\notepad.exe"), A]
    assert sorted(n for n, _q in ask(sp, CONFIG)) == ["\\Microsoft\\Windows\\X", "\\MineA", "\\MineB"]


def test_a_long_list_of_scripts_is_cut_in_the_question(pc):
    for n in range(12):
        pc.file(f"C:\\Mine\\s{n}.ps1", "x")
    pc.file("C:\\Mine\\a.vbs", " ".join(f"C:\\Mine\\s{n}.ps1" for n in range(12)))
    question = dict(ask(sp, CONFIG))["\\MineA"]
    assert question.count("(changed") == 12 and "\n...\n" in question
    pc.file("C:\\Mine\\a.vbs", " ".join(f"C:\\Mine\\s{n}.ps1" for n in range(11)))
    question = dict(ask(sp, CONFIG))["\\MineA"]
    assert question.count("(changed") == 12 and "\n...\n" not in question
    pc.tasks[:] = [("\\MineA", "wscript.exe //B C:\\Mine\\ x")]
    assert "No script is behind it." in dict(ask(sp, CONFIG))["\\MineA"]


def test_no_list_of_tasks_no_questions(monkeypatch):
    def boom(*_a, **_k):
        raise OSError
    monkeypatch.setattr("process_utils.run_program", boom)
    with pytest.raises(OSError):                                                  # the window says that it could not be told (to_sign.collect)
        ask(sp, CONFIG)


# ---- counting, ticking and taking back

def test_how_many_wait_and_which_of_them_only_confirm_your_settings(pc):
    sp.run(CONFIG)
    assert sp.waiting() == 2
    ask(sp, CONFIG)
    assert sp.confirms("\\MineA")
    sp.run({"checks": {}})
    assert sp.waiting() == 2
    ask(sp, {"checks": {}})
    assert not sp.confirms("\\MineA")                                              # Shield reports it: a signature would say something new
    sign()
    sp.run(CONFIG)
    assert sp.waiting() == 0
    pc.file("C:\\Mine\\a.vbs", "another")
    sp.run(CONFIG)
    ask(sp, CONFIG)
    assert sp.waiting() == 1 and not sp.confirms("\\MineA")                        # allowed by your settings, but not as you signed it


def test_a_signed_task_can_be_taken_back(pc):
    assert sp.in_force(CONFIG) == []
    sign()
    found = dict(sp.in_force(CONFIG))
    assert sorted(found) == ["\\MineA", "\\MineB"] and "script(s) behind it" in found["\\MineA"]
    assert sp.take_back(CONFIG, "\\MineA") == "\\MineA: your signature does not count any more." and sp.take_back(CONFIG, "\\MineA") == "There was nothing to take back."
    assert list(dict(sp.in_force(CONFIG))) == ["\\MineB"] and [n for n, _q in ask(sp, CONFIG)] == ["\\MineA"]


# ---- programs that start with Windows

@pytest.mark.parametrize("line, program", [
    ('    OneDrive    REG_SZ    "C:\\Apps\\OneDrive.exe" /background', "C:\\Apps\\OneDrive.exe"), ("    Two Words    REG_EXPAND_SZ    C:\\My Apps\\a b.exe -x", "C:\\My Apps\\a b.exe"),
    ("  A    REG_SZ    C:\\x.EXE", "C:\\x.EXE"), ("  A    REG_SZ    rundll32.exe C:\\x.dll,Go", ""), ('  A    REG_SZ    "C:\\Windows\\System32\\WScript.exe" x.vbs', ""),
    ("  A    REG_SZ    C:/Windows/cmd.exe /c x", ""), ("  A    REG_SZ    C:\\x.bat", ""), ('  A    REG_SZ    "C:\\x.scr"', ""), ("nothing", ""), ("  A    REG_SZ    ", "")])
def test_program_of(line, program):
    assert sp.program_of(line) == program


def test_variables_in_a_line_are_filled_in(monkeypatch):
    monkeypatch.setattr(sp.os.path, "expandvars", lambda t: t.replace("%windir%", "C:\\Windows"))
    assert sp.program_of("  A    REG_EXPAND_SZ    %windir%\\system32\\x.exe") == "C:\\Windows\\system32\\x.exe"


def test_signed_programs_are_counted_and_the_others_listed(monkeypatch):
    lines = ['  One    REG_SZ    "C:\\one.exe"', "  Two    REG_SZ    C:\\two.exe /x", "  Three    REG_SZ    C:\\three.exe", "  Host    REG_SZ    rundll32.exe x.dll"]
    asked = []
    monkeypatch.setattr(publishers, "signed_by", lambda paths: asked.append(paths) or {"C:\\one.exe": "Good Co", "C:\\two.exe": "Good Co"})
    monkeypatch.setattr(sp.origins, "under", lambda paths: {p: [f"      about {p}"] for p in paths})
    assert sp._by_publisher(lines) == ["Run key entry: Three    REG_SZ    C:\\three.exe", "      about C:\\three.exe", "Run key entry: Host    REG_SZ    rundll32.exe x.dll",
                                       "2 program(s) that start with Windows have a valid signature of their publisher: Good Co (2)"]
    assert asked == [["C:\\one.exe", "C:\\two.exe", "C:\\three.exe"]] and sp._by_publisher([]) == []


def test_publishers_are_asked_once_until_the_file_changes(tmp_path):
    good, bad, none = (tmp_path / n for n in ("good.exe", "bad.exe", "none.exe"))
    for f in (good, bad, none):
        f.write_text("x")
    asked, now = [], [100.0]

    def verify(paths):
        asked.append(paths)
        return {str(good): ("Valid", 'CN="Good, Co", O=Good'), str(bad): ("HashMismatch", "CN=Bad")}
    ask = lambda: publishers.signed_by([str(good), str(good), str(bad), str(none), str(tmp_path / "gone.exe")], verify, lambda: now[0])
    assert ask() == {str(good): "Good, Co"} and asked == [[str(good), str(bad), str(none)]]
    assert ask() == {str(good): "Good, Co"} and asked[1:] == [[str(none)]]                         # no answer is asked for again
    good.write_text("xy")
    assert publishers.signed_by([str(good)], lambda _p: {}, lambda: now[0]) == {}                  # what was known of the file before counts no more
    ask()
    assert asked[-1] == [str(good), str(none)]
    now[0] += publishers.KEEP
    ask()
    assert asked[-1] == [str(none)]
    now[0] += 1
    ask()
    assert asked[-1] == [str(good), str(bad), str(none)]
    assert publishers.signed_by([str(good)], lambda _p: {str(good): ("Valid", "")}, lambda: now[0] + 10 * publishers.KEEP) == {} and publishers.signed_by([], lambda _p: 1 / 0) == {}


# ---- encoded commands of an accepted kind

def test_a_command_that_says_who_gave_it_is_counted_by_name(monkeypatch):
    import base64
    line = lambda text: "parent=x\tpwsh -EncodedCommand " + base64.b64encode(text.encode("utf-16-le")).decode()
    monkeypatch.setattr(sp, "get_powershell_command_lines", lambda: [line("# who: My chat | why: a\nGet-Date"), line("# who: My chat | why: b\nGet-Item x"), line("Get-Date # nothing said"),
                                                                       line("# who: My chat | why: c\niex x")])
    issues, details = sp.check_encoded_powershell()
    assert len(issues) == 1 and details == ["Encoded PowerShell with benign-looking payload, from My chat by its own word (2 times)",
                                            "Encoded PowerShell with benign-looking payload (tool wrapper?): Get-Date # nothing said"]
