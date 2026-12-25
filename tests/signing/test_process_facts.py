"""process_facts: which code was a process started from? Only what is certain counts; everything else is "cannot be told"."""
import os
import subprocess
import sys
import time

import pytest

import process_facts as pf

WINDOWS = pytest.mark.skipif(os.name != "nt", reason="asks the real Windows")


@pytest.fixture
def app(tmp_path):
    (tmp_path / "app" / "sub").mkdir(parents=True)
    for name in ("app/__init__.py", "app/__main__.py", "app/sub/__init__.py", "app/tool.py", "app/tool.exe", "outside.py", "app/half.py"):
        (tmp_path / name).write_text("")
    (tmp_path / "app" / "nomain").mkdir()
    (tmp_path / "both").mkdir()
    (tmp_path / "ns").mkdir()
    (tmp_path / "ns" / "__main__.py").write_text("")
    (tmp_path / "both.py").write_text("")
    return tmp_path


def start(app, *words, program="python.exe", folder=None):
    return pf.Facts(str(app / "bin" / program), (program, *words), str(app if folder is None else folder), 0.0)


def name(app, *words, **k):
    code = pf.code_of(start(app, *words, **k))
    return code and os.path.relpath(code, app).replace(os.sep, "/")


def test_the_file_that_was_started(app):
    assert name(app, "-m", "app") == "app/__main__.py" and name(app, "-B", "-m", "app", "x", "outside.py") == "app/__main__.py" and name(app, "-m", "app.tool") == "app/tool.py"
    assert name(app, "app/tool.py", "-m", "other") == "app/tool.py" and name(app, str(app / "app" / "tool.py"), folder="") == "app/tool.py" and name(app, "app") == "app/__main__.py"
    assert name(app, "-W", "ignore", "-X", "utf8", "-u", "outside.py") == "outside.py" and name(app, "-Wignore", "-Xdev", "outside.py") == "outside.py" and name(app, "--version", "outside.py") == "outside.py"
    assert name(app, "--check-hash-based-pycs", "always", "outside.py") == "outside.py" and name(app, "-I", "outside.py") == "outside.py"
    assert name(app, "-Xfrozen_modules=off", "-Wdefault::ImportWarning", "outside.py") == "outside.py"
    assert pf.code_of(start(app, "x", program="JobGuard.exe")).name == "JobGuard.exe" and name(app, "outside.py", program="pythonw.exe") == "outside.py"


@pytest.mark.parametrize("words", [(), ("-c", "import app", "app/tool.py"), ("-", "app/tool.py"), ("-Bc", "x", "app/tool.py"), ("-mapp",), ("-Bm", "app"), ("-m",), ("-m", "gone"), ("-m", "app.nomain"), ("-m", "both"), ("-m", "../app"), ("-m", "app/tool"), ("-m", "ns"),
                                   ("-m", "app.sub"), ("-I", "-m", "app"), ("-P", "-m", "app"), ("-BI", "-m", "app"), ("gone.py",), ("-3", "outside.py"), ("-W",), ("",)])
def test_what_is_not_certain_is_not_told(app, words):
    assert pf.code_of(start(app, *words)) is None, words


def test_without_the_working_folder_only_a_full_path_counts(app, monkeypatch):
    monkeypatch.chdir(app)                                                    # the folder of this program is not the folder of that one
    assert name(app, "app/tool.py", folder="") is None and name(app, "-m", "app", folder="") is None


def test_the_code_must_be_inside_the_folder(app, monkeypatch):
    monkeypatch.chdir(app)
    home = str(app / "app")
    assert pf.belongs_to(start(app, "-m", "app"), home) and pf.belongs_to(start(app, "app/tool.py"), home + os.sep) and pf.belongs_to(start(app, "app/../app/tool.py"), home)
    for one, folder in ((start(app, "outside.py"), home), (start(app, "app/../outside.py"), home), (start(app, "-c", "x"), home), (None, home), (start(app, "app/tool.py"), ""), (start(app, "app/tool.py"), "app"),
                        (start(app, "app/tool.py"), str(app / "ap")), (start(app, "app/tool.py"), str(app / "app" / "tool.py"))):
        assert not pf.belongs_to(one, folder)


@pytest.mark.skipif(os.name == "nt", reason="making links needs administrator rights on Windows")
def test_a_link_into_the_folder_is_no_way_in(app):
    (app / "app" / "linked.py").symlink_to(app / "outside.py")
    assert not pf.belongs_to(start(app, "app/linked.py"), str(app / "app"))


def test_paths_that_cannot_be_compared(app, monkeypatch):
    monkeypatch.setattr(pf.os.path, "commonpath", lambda p: (_ for _ in ()).throw(ValueError()))
    assert not pf.belongs_to(start(app, "app/tool.py"), str(app / "app"))


def test_faults_are_no_answer(monkeypatch):
    monkeypatch.setattr(pf.os, "name", "nt")
    for wrong in (OSError(), UnicodeError(), ValueError()):
        monkeypatch.setattr(pf, "_ask", lambda pid, w=wrong: (_ for _ in ()).throw(w))
        assert pf.facts(1) is None
    monkeypatch.setattr(pf, "_ask", lambda pid: pid)
    assert pf.facts("12") == 12 and pf.facts("x") is None
    monkeypatch.setattr(pf.os, "name", "posix")
    assert pf.facts(12) is None


@pytest.mark.real_windows
@WINDOWS
def test_the_real_windows(tmp_path):
    (tmp_path / "pröd").mkdir()
    (tmp_path / "pröd" / "__init__.py").write_text("")
    (tmp_path / "pröd" / "__main__.py").write_text("import time; time.sleep(30)")
    before = time.time()
    child = subprocess.Popen([sys.executable, "-B", "-m", "pröd", 'a "b" c'], cwd=tmp_path)
    try:
        for _ in range(50):
            one = pf.facts(child.pid)
            if one and one.folder:
                break
            time.sleep(0.1)
        assert one.started_with[1:] == ("-B", "-m", "pröd", 'a "b" c') and os.path.samefile(one.folder, tmp_path) and before - 1 <= one.since <= time.time() + 1
        assert pf.belongs_to(one, str(tmp_path / "pröd")) and not pf.belongs_to(one, str(tmp_path / "other"))
    finally:
        child.kill()
        child.wait()
    assert pf.facts(child.pid) is None and pf.facts(0) is None


@pytest.mark.real_windows
@WINDOWS
def test_whether_a_program_has_administrator_rights():
    import ctypes
    assert pf.elevated(os.getpid()) is bool(ctypes.windll.shell32.IsUserAnAdmin()) and pf.elevated(0) is None


def test_elsewhere_nobody_can_say(monkeypatch):
    monkeypatch.setattr(pf.os, "name", "posix")
    assert pf.elevated(1) is None
