"""Undo: copies of project files, what changed since the starting point, and putting a file back without losing anything."""
import gzip
import importlib.util
import json
import os
import shutil
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

import pytest

import review
from undo import __main__ as command
from undo import compare, store as st
from undo.store import Kept, Snapshot, Store, UndoError

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_project_undo", ROOT / "checks" / "check_project_undo.py")
pu = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pu)
needs_git = pytest.mark.skipif(not shutil.which("git"), reason="git is not here")
links = pytest.mark.skipif(os.name == "nt", reason="making links needs administrator rights on Windows")


@pytest.fixture(autouse=True)
def the_same_bytes_on_every_system(monkeypatch):
    monkeypatch.setattr(Path, "write_text", lambda p, text: p.write_bytes(text.encode("utf-8")))         # Windows would write other line ends


@pytest.fixture
def folder(tmp_path):
    f = tmp_path / "Demo"
    (f / "sub").mkdir(parents=True)
    (f / "a.txt").write_text("one\ntwo\nthree\n")
    (f / "sub" / "b.txt").write_text("bee\n")
    return f


@pytest.fixture
def s(tmp_path):
    return Store(tmp_path / "undo")


def write(path, text, later=1):
    """Write, and give the file another time, as a real change has."""
    t = path.stat().st_mtime_ns if path.exists() else 0
    path.write_text(text)
    os.utime(path, ns=(t + later * 10 ** 9, t + later * 10 ** 9)) if t else None


def kinds(s, folder):
    return [(c.path, c.kind) for c in compare.changes(s.start(folder), s.take(folder))]


# ---- taking

def test_the_first_look_is_the_starting_point_and_a_quiet_look_writes_nothing(s, folder):
    first = s.take(folder)
    assert set(first.files) == {"a.txt", "sub/b.txt"} and s.get(first.files["a.txt"].sha) == b"one\ntwo\nthree\n"
    assert s.start(folder).files == first.files and s.take(folder).taken == first.taken and len(s.names(folder)) == 1
    assert s.folders() == [str(folder)]


def test_only_changed_files_are_read_again(s, folder, monkeypatch):
    s.take(folder)
    write(folder / "a.txt", "new\n")
    read, real = [], Path.read_bytes
    monkeypatch.setattr(st.Path, "read_bytes", lambda p: read.append(p.name) or real(p))
    s.take(folder)
    assert [n for n in read if n.endswith(".txt")] == ["a.txt"]


def test_new_changed_gone_and_moved(s, folder):
    s.take(folder)
    write(folder / "a.txt", "one\n2\nthree\n")
    (folder / "sub" / "b.txt").rename(folder / "c.txt")
    (folder / "n.txt").write_text("n")
    found = compare.changes(s.start(folder), s.take(folder))
    assert [(c.path, c.kind, c.moved) for c in found] == [("a.txt", "changed", ""), ("c.txt", "new", "sub/b.txt"), ("n.txt", "new", ""), ("sub/b.txt", "gone", "c.txt")]
    assert "-two\n+2" in compare.difference(s, found[0]) and compare.difference(s, found[1]) == "The same content was sub/b.txt before."
    assert compare.difference(s, found[3]) == "The same content is there as c.txt." and compare.difference(s, found[2]).endswith("+n")


def test_the_same_content_in_two_places_is_not_called_moved(s, folder):
    (folder / "x1").write_text("same")
    s.take(folder)
    (folder / "x1").unlink()
    (folder / "x2").write_text("same")
    (folder / "x3").write_text("same")
    assert all(not c.moved for c in compare.changes(s.start(folder), s.take(folder)))


def test_a_new_time_with_the_same_content_is_no_change(s, folder):
    s.take(folder)
    write(folder / "a.txt", "one\ntwo\nthree\n")
    assert kinds(s, folder) == []


@pytest.mark.parametrize("name", [".env", ".env.local", "prod.env", "server.PEM", "id_rsa", "id_ed25519.pub", "my_credentials.json", "client_secret.json", "token.txt", ".npmrc", "config.local.json", "x.kdbx"])
def test_files_that_can_hold_keys_are_only_listed(s, folder, name):
    (folder / name).write_text("SENTINEL")
    kept = s.take(folder).files[name]
    assert (kept.sha, kept.why) == ("", "secret") and b"SENTINEL" not in b"".join(st.zlib.decompress(p.read_bytes()) for p in s.root.rglob("*.z"))
    write(folder / name, "SENTINEL2")
    (c,) = compare.changes(s.start(folder), s.take(folder))
    assert c.kind == "changed" and "keys or passwords" in compare.why_not(c) and "SENTINEL" not in compare.difference(s, c)


def test_ordinary_names_are_kept():
    assert not any(st.is_secret(n) for n in ("a.py", "environment.md", "keyboard.py", "README.md", "config.json", "token_count.py", "Check_Secrets.PS1", "passwords.md"))
    assert st.is_secret("tokens.py.txt") and st.is_secret("api_token") and st.is_secret("Passwords.xlsx")


def test_a_big_file_is_only_listed(s, folder, monkeypatch):
    monkeypatch.setattr(st, "MAX_FILE", 10)
    (folder / "ten").write_text("x" * 10)
    (folder / "eleven").write_text("x" * 11)
    files = s.take(folder).files
    assert files["ten"].sha and files["eleven"].why == "big"


def test_a_file_in_use_is_tried_again(s, folder, monkeypatch):
    real = Path.read_bytes
    monkeypatch.setattr(st.Path, "read_bytes", lambda p: (_ for _ in ()).throw(PermissionError()) if p.name == "a.txt" else real(p))
    assert s.take(folder).files["a.txt"].why == "unread"
    monkeypatch.setattr(st.Path, "read_bytes", real)
    assert s.take(folder).files["a.txt"].sha


def test_too_many_files_and_too_much_at_once(s, folder, monkeypatch):
    monkeypatch.setattr(st, "MAX_FILES", 2)
    s.take(folder)
    (folder / "c").write_text("c")
    with pytest.raises(UndoError, match="more than 2 files"):
        s.take(folder)
    monkeypatch.setattr(st, "MAX_FILES", 100)
    monkeypatch.setattr(st, "MAX_NEW", 1024 * 1024)
    (folder / "c").write_text("c" * 1024 * 1024)
    s.take(folder)
    (folder / "d").write_text("c" * (1024 * 1024 + 1))
    with pytest.raises(UndoError, match="more than 1 MB"):
        s.take(folder)


def test_a_folder_that_cannot_be_opened_now_is_not_called_gone(s, folder, monkeypatch):
    s.take(folder)
    real = os.scandir
    monkeypatch.setattr(st.os, "scandir", lambda p: (_ for _ in ()).throw(PermissionError()) if Path(p).name == "sub" else real(p))
    now = s.take(folder)
    assert "sub/b.txt" in now.files and compare.changes(s.start(folder), now) == []
    monkeypatch.setattr(st.os, "scandir", lambda p: (_ for _ in ()).throw(PermissionError()))
    with pytest.raises(OSError):
        s.take(folder)


@links
def test_links_are_not_followed(s, folder, tmp_path):
    away = tmp_path / "away"
    away.mkdir()
    (away / "private.txt").write_text("private")
    (folder / "link").symlink_to(away)
    (folder / "file").symlink_to(away / "private.txt")
    assert set(s.take(folder).files) == {"a.txt", "sub/b.txt"}


def test_names_left_out_and_own_leftovers(s, folder):
    (folder / "Node_Modules").mkdir()
    (folder / "Node_Modules" / "x").write_text("x")
    (folder / ("a.txt.1" + st.TMP)).write_text("x")
    assert set(s.take(folder, {"node_modules"}).files) == {"a.txt", "sub/b.txt"}


def test_a_clock_that_was_set_back_keeps_the_order(s, folder):
    late = datetime(2026, 12, 31, 12)
    s.take(folder, now=late)
    write(folder / "a.txt", "2")
    second = s.take(folder, now=datetime(2026, 1, 1))
    assert second.when == late + timedelta(microseconds=1) and s.newest(folder).taken == second.taken


def test_damaged_snapshots_are_passed_over_and_damaged_content_is_never_used(s, folder):
    first = s.take(folder)
    write(folder / "a.txt", "2")
    second = s.take(folder)
    (s._place(folder) / f"{second.taken}.json.gz").write_bytes(b"nonsense")
    assert s.newest(folder).taken == first.taken and s.folders() == [str(folder)]
    blob = s._blob(first.files["a.txt"].sha)
    blob.write_bytes(st.zlib.compress(b"evil"))
    with pytest.raises(UndoError, match="changed after it was made"):
        s.get(first.files["a.txt"].sha)
    blob.write_bytes(b"nonsense")
    with pytest.raises(UndoError, match="cannot be read"):
        s.get(first.files["a.txt"].sha)
    (s._place(folder) / "start.json.gz").write_bytes(gzip.compress(json.dumps({"files": {}, "unread": [], "taken": "never", "folder": "x"}).encode()))
    with pytest.raises(UndoError, match="snapshot start cannot be read"):
        s.start(folder)


def test_when_the_copies_cannot_be_written(s, folder):
    s.root.write_text("a file where the folder should be")
    with pytest.raises(UndoError, match="cannot be written"):
        s.take(folder)


# ---- the starting point

def test_accepting_one_file_and_starting_from_now(s, folder):
    s.take(folder)
    write(folder / "a.txt", "2")
    (folder / "n.txt").write_text("n")
    (folder / "sub" / "b.txt").unlink()
    found = {c.path: c for c in compare.changes(s.start(folder), s.take(folder))}
    s.accept(folder, "a.txt", found["a.txt"].new)
    s.accept(folder, "sub/b.txt", None)
    assert kinds(s, folder) == [("n.txt", "new")] and len(s.names(folder)) == 2
    assert len(compare.versions(s, folder, "a.txt")) == 2                         # accepting takes no version away
    s.set_start(folder, s.newest(folder))
    assert kinds(s, folder) == []


def test_accepting_before_the_first_look(s, folder):
    with pytest.raises(UndoError, match="no starting point"):
        s.accept(folder, "a.txt", None)


def test_a_lost_starting_point_becomes_the_look_before_the_change(s, folder):
    s.take(folder)
    (s._place(folder) / "start.json.gz").unlink()
    write(folder / "a.txt", "2")
    s.take(folder)
    assert kinds(s, folder) == [("a.txt", "changed")]
    (s._place(folder) / "start.json.gz").unlink()
    s.take(folder)
    assert kinds(s, folder) == []


# ---- putting back

def test_a_changed_file_is_put_back_and_its_content_is_kept(s, folder):
    old = s.take(folder).files["a.txt"].sha
    write(folder / "a.txt", "broken by an agent")                                # no scan saw this content
    shown = s.state_of(folder, "a.txt")
    os.chmod(folder / "a.txt", 0o755)
    assert s.put_back(folder, "a.txt", old, shown) == "put back"
    assert (folder / "a.txt").read_bytes() == b"one\ntwo\nthree\n" and s.get(shown) == b"broken by an agent"
    assert os.name == "nt" or (folder / "a.txt").stat().st_mode & 0o777 == 0o755
    assert not list(folder.rglob("*" + st.TMP)) and kinds(s, folder) == []
    assert s.put_back(folder, "a.txt", shown, old) == "put back" and (folder / "a.txt").read_text() == "broken by an agent"      # and the other way


def test_what_no_scan_saw_is_a_version_after_putting_back(s, folder):
    old = s.take(folder, now=datetime(2026, 6, 1)).files["a.txt"].sha
    write(folder / "a.txt", "never seen by a scan")
    shown = s.state_of(folder, "a.txt")
    s.put_back(folder, "a.txt", old, shown, now=datetime(2026, 6, 2))
    s.take(folder, now=datetime(2026, 6, 3))
    assert s.tidy(1, 300, now=datetime(2026, 6, 3)) == 1                          # the first one goes, and unused content with it
    assert s.get(shown) == b"never seen by a scan" and shown in {k.sha for _w, k in compare.versions(s, folder, "a.txt") if k}
    names = s.names(folder)
    s.put_back(folder, "a.txt", shown, old)
    assert s.names(folder) == names                                                # known already: no snapshot for nothing


def test_a_deleted_file_and_its_folder_come_back(s, folder):
    old = s.take(folder).files["sub/b.txt"].sha
    shutil.rmtree(folder / "sub")
    assert s.put_back(folder, "sub/b.txt", old, "") == "put back" and (folder / "sub" / "b.txt").read_text() == "bee\n"


def test_a_new_file_is_moved_and_never_deleted(s, folder):
    s.take(folder)
    (folder / "sub" / "n.txt").write_text("n")
    done = s.put_back(folder, "sub/n.txt", "", s.state_of(folder, "sub/n.txt"), now=datetime(2026, 1, 2, 3, 4, 5))
    aside = s.root / "moved" / "20260102-030405-000000" / "sub" / "n.txt"
    assert done == f"moved to {aside}" and aside.read_text() == "n" and not (folder / "sub" / "n.txt").exists()
    assert s.put_back(folder, "sub/n.txt", "", "") == "it is gone already"


def test_nothing_is_touched_when_the_file_changed_again(s, folder):
    old = s.take(folder).files["a.txt"].sha
    write(folder / "a.txt", "2")
    shown = s.state_of(folder, "a.txt")
    write(folder / "a.txt", "your own later work")
    for to in (old, ""):
        with pytest.raises(UndoError, match="changed again"):
            s.put_back(folder, "a.txt", to, shown)
    with pytest.raises(UndoError, match="changed again"):
        s.put_back(folder, "a.txt", old, "")
    assert (folder / "a.txt").read_text() == "your own later work"


def test_nothing_is_touched_when_the_copy_is_damaged_or_cannot_be_written(s, folder, monkeypatch):
    old = s.take(folder).files["a.txt"].sha
    write(folder / "a.txt", "2")
    shown = s.state_of(folder, "a.txt")
    real = os.replace
    monkeypatch.setattr(st.os, "replace", lambda a, b: (_ for _ in ()).throw(PermissionError()) if Path(b).name == "a.txt" else real(a, b))
    with pytest.raises(UndoError, match="Nothing was changed"):
        s.put_back(folder, "a.txt", old, shown)
    assert (folder / "a.txt").read_text() == "2" and not list(folder.rglob("*" + st.TMP))
    monkeypatch.setattr(st.os, "replace", real)
    s._blob(old).unlink()
    with pytest.raises(UndoError, match="cannot be read"):
        s.put_back(folder, "a.txt", old, shown)
    assert (folder / "a.txt").read_text() == "2"


@pytest.mark.parametrize("path", ["", "../x", "sub/../../x", "/etc/x", "C:/x", "a\\b", "sub//x", "./a.txt", "a.txt:stream"])
def test_paths_that_leave_the_folder_are_refused(s, folder, path):
    sha = s.put(b"x")
    with pytest.raises(UndoError, match="not in the folder"):
        s.put_back(folder, path, sha, "")


@links
def test_a_link_on_the_way_is_refused(s, folder, tmp_path):
    away = tmp_path / "away"
    away.mkdir()
    old = s.take(folder).files["sub/b.txt"].sha
    shutil.rmtree(folder / "sub")
    (folder / "sub").symlink_to(away)
    with pytest.raises(UndoError, match="through a link"):
        s.put_back(folder, "sub/b.txt", old, "")
    assert not list(away.iterdir())


def test_a_file_that_cannot_be_read_now(s, folder, monkeypatch):
    s.take(folder)
    monkeypatch.setattr(st.Path, "read_bytes", lambda p: (_ for _ in ()).throw(PermissionError()))
    with pytest.raises(UndoError, match="Close the program"):
        s.state_of(folder, "a.txt")


# ---- keeping it small

def history_of(s, folder, days):
    base = datetime(2026, 6, 1)
    for n, day in enumerate(days):
        write(folder / "a.txt", f"version {n}")
        s.take(folder, now=base + timedelta(days=day))
    return base


def test_old_snapshots_go_with_their_content_and_the_start_and_newest_stay(s, folder):
    base = history_of(s, folder, [0, 10, 40, 41])
    middle = s.load(folder, s.names(folder)[1]).files["a.txt"].sha
    first = s.start(folder).files["a.txt"].sha
    assert s.tidy(30, 300, now=base + timedelta(days=40)) == 1 and s._blob(first).exists() and s._blob(middle).exists()      # day 10 is exactly 30 days old
    assert s.tidy(30, 300, now=base + timedelta(days=41)) == 1
    assert not s._blob(middle).exists() and s.get(first) == b"version 0" and len(s.names(folder)) == 2
    assert s.tidy(0, 300, now=base + timedelta(days=400)) == 1 and len(s.names(folder)) == 1 and s.start(folder)


def test_the_oldest_go_first_when_it_is_too_much(s, folder):
    for n in range(8):
        (folder / "a.txt").write_bytes(os.urandom(300 * 1024))
        os.utime(folder / "a.txt", ns=(n * 10 ** 9, n * 10 ** 9))
        s.take(folder, now=datetime(2026, 6, 1) + timedelta(hours=n))
    names = s.names(folder)
    assert s.tidy(30, 3, now=datetime(2026, 6, 2)) == 0
    assert s.tidy(30, 1, now=datetime(2026, 6, 2)) > 0
    assert s.names(folder) == names[-len(s.names(folder)):] and s.size() <= 1024 * 1024 and s.start(folder)


def test_nothing_is_swept_while_a_snapshot_cannot_be_read(s, folder):
    base = history_of(s, folder, [0, 1, 2, 3])
    middle = s.load(folder, s.names(folder)[1]).files["a.txt"].sha
    (s._place(folder) / f"{s.names(folder)[3]}.json.gz").write_bytes(b"x")
    s.tidy(1, 300, now=base + timedelta(days=30))
    assert s._blob(middle).exists()


# ---- what is said

def test_text_that_is_not_shown(s, folder, monkeypatch):
    (folder / "bin").write_bytes(b"\0\1")
    (folder / "ends").write_bytes(b"a\r\n")
    s.take(folder)
    write(folder / "bin", "text")
    os.utime(folder / "ends", ns=(5, 5))
    (folder / "ends").write_bytes(b"a\n")
    (folder / "empty").write_text("")
    said = {c.path: compare.difference(s, c) for c in compare.changes(s.start(folder), s.take(folder))}
    assert said["bin"] == "No text, or too long to compare here. Before: 2 bytes. Now: 4 bytes."
    assert said["ends"].startswith("Only the line ends") and said["empty"] == "The file is empty."
    (folder / "long").write_text("\n".join(map(str, range(5000))))
    c = [c for c in compare.changes(s.start(folder), s.take(folder)) if c.path == "long"][0]
    assert compare.difference(s, c).endswith("... and 2001 more lines")
    monkeypatch.setattr(compare, "TEXT_LIMIT", 10)
    assert compare.difference(s, c).startswith("No text, or too long")
    monkeypatch.setattr(compare, "TEXT_LIMIT", 10 ** 9)
    (folder / "huge").write_text("x\n" * 40001)
    c = [c for c in compare.changes(s.start(folder), s.take(folder)) if c.path == "huge"][0]
    assert compare.difference(s, c) == "Too long to compare here: 0 lines before, 40001 now."
    s._blob(c.new.sha).unlink()
    assert "cannot be read" in compare.difference(s, c)


def test_when_a_change_was_first_seen(s, folder):
    base = history_of(s, folder, [0, 1])
    (folder / "other").write_text("x")
    s.take(folder, now=base + timedelta(days=2))
    (c,) = [c for c in compare.changes(s.start(folder), s.newest(folder)) if c.path == "a.txt"]
    history = compare.History(s, folder)
    assert compare.seen_between(history, c) == (base, base + timedelta(days=1)) == compare.seen_between(history, c)
    assert compare.seen_between(compare.History(s, folder, 1), c) == (None, base + timedelta(days=2))
    (folder / "a.txt").unlink()
    s.take(folder, now=base + timedelta(days=3))
    (gone,) = [c for c in compare.changes(s.start(folder), s.newest(folder)) if c.path == "a.txt"]
    assert compare.seen_between(compare.History(s, folder), gone) == (base + timedelta(days=2), base + timedelta(days=3))


def test_versions_of_one_file(s, folder):
    base = history_of(s, folder, [0, 1])
    (folder / "a.txt").unlink()
    s.take(folder, now=base + timedelta(days=2))
    (folder / "other").write_text("x")
    s.take(folder, now=base + timedelta(days=3))
    assert [(w, k and s.get(k.sha)) for w, k in compare.versions(s, folder, "a.txt")] == [(base, b"version 0"), (base + timedelta(days=1), b"version 1"), (base + timedelta(days=2), None)]
    assert [w for w, _k in compare.versions(s, folder, "other")] == [base + timedelta(days=3)] and compare.versions(s, folder, "never") == []


# ---- the command

def test_the_command(s, folder, capsys):
    base = history_of(s, folder, [0, 1])
    old = compare.versions(s, folder, "a.txt")[0][1].sha
    assert command.main([], store=s) == 0
    said = capsys.readouterr().out
    assert f"{folder}: 2 snapshots" in said and "changed a.txt" in said and str(base.year) in said
    assert command.main(["versions", str(folder / "a.txt")], store=s) == 0 and old[:12] in capsys.readouterr().out
    assert command.main(["versions", str(folder / "never")], store=s) == 1
    assert command.main(["put-back", str(folder / "a.txt"), old[:12]], lambda _q: "no", s) == 1 and (folder / "a.txt").read_text() == "version 1"
    for wrong in (old[:5], "ffffffff"):
        assert command.main(["put-back", str(folder / "a.txt"), wrong], lambda _q: "yes", s) == 1
    assert command.main(["put-back", str(folder / "a.txt"), old[:12]], lambda _q: "yes", s) == 0 and (folder / "a.txt").read_text() == "version 0"
    assert command.main(["versions", str(folder.parent / "x")], store=s) == 1 and "not in a folder" in capsys.readouterr().err
    assert command.main(["what"], store=s) == command.main(["put-back", "x"], store=s) == command.main(["versions"], store=s) == 2


def test_the_command_takes_the_nearest_folder_and_no_unclear_version(s, folder, monkeypatch, capsys):
    s.take(folder)
    s.take(folder / "sub")
    write(folder / "sub" / "b.txt", "2")
    s.take(folder / "sub")
    assert command._find(s, str(folder / "sub" / "b.txt")) == (folder / "sub", "b.txt")
    when = datetime(2026, 1, 1)
    monkeypatch.setattr(compare, "versions", lambda *_a: [(when, Kept(1, 1, "abcdef01")), (when, Kept(1, 1, "abcdef02")), (when, None), (when, Kept(1, 1))])
    assert command.main(["put-back", str(folder / "a.txt"), "abcdef"], lambda _q: "yes", s) == 1 and "no such version" in capsys.readouterr().err


# ---- the check

@pytest.fixture
def config(folder, tmp_path, monkeypatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.setattr(pu, "ROOT", folder)
    return {"checks": {"project_undo": {"enabled": True}}}


def test_the_check_says_what_changed(config, folder):
    with pytest.raises(review.ReviewError, match="Press Scan Now first"):
        pu.review_items(config)
    r = pu.run(config)
    assert (r.status, r.message) == ("PASS", "Nothing changed since your starting point") and any("Demo: 2 files, starting point 20" in d for d in r.details)
    write(folder / "a.txt", "2")
    (folder / "sub" / "b.txt").rename(folder / "c.txt")
    (folder / ".env").write_text("K=1")
    r = pu.run(config)
    assert r.status == "PASS" and r.message == "4 file(s) are different from your starting point"
    assert r.details[:4] == ["Demo: .env is new", "Demo: a.txt is changed", "Demo: c.txt is new (moved: sub/b.txt)", "Demo: sub/b.txt is gone (moved: c.txt)"]
    assert any("1 only listed" in d for d in r.details)
    ok, lines = pu.action(config)
    assert ok and "for 1 folder(s)" in lines[-1] and pu.run(config).message.startswith("Nothing changed")


def test_the_window_accepts_and_puts_back(config, folder):
    pu.run(config)
    write(folder / "a.txt", "2")
    (folder / "n.txt").write_text("n")
    (folder / "sub" / "b.txt").unlink()
    (folder / ".env").write_text("K=1")
    items = {i.key.split("|")[1]: i for i in pu.review_items(config)}
    assert set(items) == {".env", "a.txt", "n.txt", "sub/b.txt"} and "+2" in items["a.txt"].text and items["a.txt"].refuse and "between 20" in dict(items["a.txt"].facts)["Changed"]
    assert not items[".env"].refuse and "K=1" not in repr(items[".env"]) and "Look out" in dict(items[".env"].facts)
    with pytest.raises(review.ReviewError, match="did not keep"):
        pu.review_refuse(config, items[".env"], "")
    assert pu.review_accept(config, items[".env"], "") and pu.review_refuse(config, items["a.txt"], "") and pu.review_refuse(config, items["sub/b.txt"], "") and pu.review_refuse(config, items["n.txt"], "")
    assert (folder / "a.txt").read_text() == "one\ntwo\nthree\n" and (folder / "sub" / "b.txt").exists() and not (folder / "n.txt").exists() and (folder / ".env").exists()
    assert pu.review_items(config) == []
    with pytest.raises(review.ReviewError, match="not shown"):
        pu.review_accept(config, items["a.txt"], "")


def test_your_later_work_is_never_overwritten_from_the_window(config, folder):
    pu.run(config)
    write(folder / "a.txt", "agent")
    (item,) = pu.review_items(config)
    write(folder / "a.txt", "mine")
    with pytest.raises(review.ReviewError, match="changed again"):
        pu.review_refuse(config, item, "")
    assert pu.review_accept(config, item, "") and (folder / "a.txt").read_text() == "mine"
    assert "+mine" in pu.review_items(config)[0].text                              # what was not shown is not accepted


def test_folders_come_from_project_safety(config, folder, tmp_path):
    more = tmp_path / "More"
    (more / "Drafts").mkdir(parents=True)
    (more / "x.txt").write_text("x")
    (more / "Drafts" / "y.txt").write_text("y")
    config["checks"]["project_safety"] = {"folders": [str(more), str(tmp_path / "nowhere")], "skip_folders": ["drafts"]}
    r = pu.run(config)
    assert any(d.startswith("More: 1 files") for d in r.details) and "not checked: nowhere (the folder was not found)" in r.details


def test_it_says_error_when_it_could_not_keep_something(config, folder, monkeypatch):
    monkeypatch.setattr(st, "MAX_FILES", 1)
    r = pu.run(config)
    assert r.status == "ERROR" and r.details[0].startswith("Demo: it has more than 1 files")
    ok, lines = pu.action(config)
    assert not ok and lines[0].startswith("Demo:")
    monkeypatch.setattr(st, "MAX_FILES", 100)
    config["checks"]["project_undo"]["keep_days"] = "many"
    assert pu.run(config).status == "ERROR"
    monkeypatch.setattr(st.os, "scandir", lambda p: (_ for _ in ()).throw(PermissionError()))
    assert "Demo: it could not be read (PermissionError)" in pu.run(config).details


def test_the_window_says_why_when_the_folder_cannot_be_read(config, folder, monkeypatch):
    pu.run(config)
    monkeypatch.setattr(st, "MAX_FILES", 1)
    with pytest.raises(review.ReviewError, match="Demo: it has more than 1 files"):
        pu.review_items(config)


def test_a_file_that_was_too_big_before_cannot_be_put_back(s, folder, monkeypatch):
    monkeypatch.setattr(st, "MAX_FILE", 5)
    s.take(folder)
    write(folder / "a.txt", "2")
    (c,) = compare.changes(s.start(folder), s.take(folder))
    assert c.new.sha and "over 5 MB" in compare.why_not(c)


def test_no_folder_is_a_skip(config, folder):
    shutil.rmtree(folder)
    assert pu.run(config).status == "SKIP"


@needs_git
def test_what_git_ignores_is_left_out_also_in_a_project_deeper_down(config, folder):
    deep = folder / "one" / "two"
    deep.mkdir(parents=True)
    for args in (["init", "-q"],):
        subprocess.run(["git", "-C", str(deep), *args], check=True)
    (deep / ".gitignore").write_text("logs/\n*.log\n")
    (deep / "logs").mkdir()
    (deep / "logs" / "x").write_text("x")
    (deep / "y.log").write_text("y")
    (deep / "z.py").write_text("z")
    pu.run(config)
    assert {p for p in Store().newest(folder).files if p.startswith("one")} == {"one/two/.gitignore", "one/two/z.py"}


@needs_git
@pytest.mark.parametrize("answer", ["none", "error", "late"])
def test_when_git_gives_no_answer_nothing_is_copied(config, folder, monkeypatch, answer):
    (folder / ".git").mkdir()
    import project_files

    def run(*_a, **_k):
        if answer == "late":
            raise subprocess.TimeoutExpired("git", 1)
        return subprocess.CompletedProcess("git", 1 if answer == "error" else 0, None if answer == "none" else "", "")
    if answer != "none":
        monkeypatch.setattr(project_files, "run_hidden", run)
        r = pu.run(config)
        assert r.status == "ERROR" and "git gave no answer" in r.details[0] and not Store().names(folder)
    else:
        monkeypatch.setattr(pu, "git_program", lambda: "")                        # no git on this PC: nothing to ask
        assert pu.run(config).status == "PASS"


def test_many_changes_are_shortened(config, folder, monkeypatch):
    pu.run(config)
    for n in range(45):
        (folder / f"n{n}").write_text(str(n))
    assert "... and 5 more" in pu.run(config).details and len(pu.review_items(config)) == 45
    monkeypatch.setattr(pu, "PAGES", 7)
    assert len(pu.review_items(config)) == 7


def test_same_falls_back_to_size_and_time_without_content():
    assert Kept(1, 2).same(Kept(1, 2, "x")) and not Kept(1, 2).same(Kept(1, 3)) and not Kept(1, 2, "a").same(None) and Kept(1, 2, "a").same(Kept(9, 9, "a"))
    assert Snapshot("f", "20260102-030405-000006").when == datetime(2026, 1, 2, 3, 4, 5, 6)
