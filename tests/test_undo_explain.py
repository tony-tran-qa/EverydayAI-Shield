"""undo/explain.py: a change that is exactly what the git history holds is known; everything else stays a question."""
import importlib.util
import subprocess
from pathlib import Path

import pytest

from project_files import ask_git, git_program
from undo import compare, explain
from undo.store import Store

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_project_undo_x", ROOT / "checks" / "check_project_undo.py")
pu = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pu)
GIT = git_program()
pytestmark = pytest.mark.skipif(not GIT, reason="git is not here")


def git(folder, *args):
    who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "init.defaultBranch=main"]
    return subprocess.run([GIT, *who, "-C", str(folder), *args], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def pc(tmp_path, monkeypatch):
    """A project with one pushed commit, a starting point, and a place for the copies."""
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    folder, remote = tmp_path / "Demo", tmp_path / "remote.git"
    folder.mkdir()
    remote.mkdir()
    git(remote, "init", "-q", "--bare")
    git(folder, "init", "-q")
    for name in ("a.txt", "b.txt", "old.txt"):
        (folder / name).write_bytes(name.encode() + b"\n")
    git(folder, "add", ".")
    git(folder, "commit", "-q", "-m", "one")
    git(folder, "remote", "add", "origin", str(remote))
    git(folder, "push", "-q", "-u", "origin", "main")
    monkeypatch.setattr(pu, "_folders", lambda config: ([folder], [], {".git"}))
    assert pu.run({}).message == "Nothing changed since your starting point"
    return folder


def commit(folder, push=False):
    git(folder, "add", "-A")
    git(folder, "commit", "-q", "-m", "more")
    if push:
        git(folder, "push", "-q")
    return git(folder, "rev-parse", "HEAD")[:7]


def test_what_was_pushed_is_known_and_the_rest_is_named(pc):
    (pc / "a.txt").write_bytes(b"two\r\n")                                  # git stores it with other line ends
    (pc / "new.txt").write_bytes(b"new\n")
    assert pu.run({}).message == "2 changed file(s) that no commit explains"
    (pc / "a.txt").write_bytes(b"two\n")
    one = commit(pc, push=True)
    (pc / "a.txt").write_bytes(b"two\r\n")
    r = pu.run({})
    assert r.status == "PASS" and r.message == "Every change is in your git history (2 file(s) since your starting point)"
    assert f"Demo: 2 changed file(s) are exactly as in what you pushed, commit {one}" in r.details and not any("is changed" in d or "is new" in d for d in r.details)
    (pc / "b.txt").write_bytes(b"by hand\n")
    r = pu.run({})
    assert r.message == "1 changed file(s) that no commit explains; 2 more are in your git history" and r.details[0] == "Demo: b.txt is changed"


def test_a_commit_that_is_not_pushed_is_said_as_such(pc):
    (pc / "a.txt").write_bytes(b"two\n")
    first = commit(pc, push=True)
    (pc / "b.txt").write_bytes(b"two\n")
    second = commit(pc)
    r = pu.run({})
    assert r.message.startswith("Every change") and f"Demo: 1 changed file(s) are exactly as in what you pushed, commit {first}" in r.details
    assert f"Demo: 1 changed file(s) are exactly as in your commit {second} (not pushed yet)" in r.details


def test_one_byte_more_is_not_known(pc):
    (pc / "a.txt").write_bytes(b"two\n")
    commit(pc, push=True)
    for data in (b"two\n\n", b"two", b"two\r\n#", b"a.txt\n\n", b"\n"):
        (pc / "a.txt").write_bytes(data)
        assert pu.run({}).message == "1 changed file(s) that no commit explains", data


def test_the_right_content_under_another_name_is_not_known(pc):
    (pc / "a.txt").write_bytes(b"two\n")
    commit(pc, push=True)
    (pc / "copy.txt").write_bytes(b"two\n")
    assert pu.run({}).details[0] == "Demo: copy.txt is new"


def test_a_file_that_a_commit_took_out_is_known_and_one_that_only_vanished_is_not(pc):
    (pc / "old.txt").unlink()
    assert pu.run({}).details[0] == "Demo: old.txt is gone"
    one = commit(pc)
    assert f"Demo: 1 changed file(s) are exactly as in your commit {one} (not pushed yet)" in pu.run({}).details
    git(pc, "push", "-q")
    assert f"Demo: 1 changed file(s) are exactly as in what you pushed, commit {one}" in pu.run({}).details
    (pc / "b.txt").unlink()
    r = pu.run({})
    assert r.details[0] == "Demo: b.txt is gone" and "1 changed file(s) that no commit explains; 1 more" in r.message


def test_a_file_that_was_never_in_git_and_is_gone_is_not_known(tmp_path, pc):
    (pc / "note.txt").write_bytes(b"x")
    pu.action({})
    (pc / "note.txt").unlink()
    assert pu.run({}).details[0] == "Demo: note.txt is gone"


def test_a_project_deeper_down_uses_its_own_history(pc):
    inner = pc / "tools" / "inner"
    inner.mkdir(parents=True)
    git(inner, "init", "-q")
    (inner / "x.txt").write_bytes(b"x\n")
    assert pu.run({}).details[0] == "Demo: tools/inner/x.txt is new"
    one = commit(inner)
    assert f"Demo: 1 changed file(s) are exactly as in your commit {one} (not pushed yet)" in pu.run({}).details


def test_the_window_shows_the_unknown_first_and_can_put_both_back(pc):
    (pc / "a.txt").write_bytes(b"two\n")
    one = commit(pc, push=True)
    (pc / "b.txt").write_bytes(b"by hand\n")
    pu.run({})
    unknown, known = pu.review_items({})
    assert unknown.title == "b.txt is changed" and dict(unknown.facts)["Known"] == "No commit holds this"
    assert known.title == "a.txt is changed" and dict(known.facts)["Known"] == f"Yes, exactly as in what you pushed, commit {one}"
    assert pu.review_refuse({}, known, "") and (pc / "a.txt").read_bytes() == b"a.txt\n"


def test_without_git_or_without_an_answer_nothing_is_known(pc, monkeypatch):
    (pc / "a.txt").write_bytes(b"two\n")
    commit(pc, push=True)
    assert pu.run({}).message.startswith("Every change")
    real = pu.ask_git
    monkeypatch.setattr(pu, "ask_git", lambda g, repo, *args: None if args[0] == "rev-parse" else real(g, repo, *args))
    assert pu.run({}).message == "1 changed file(s) that no commit explains"
    monkeypatch.setattr(pu, "ask_git", lambda g, repo, *args: (_ for _ in ()).throw(OSError()) if args[0] == "ls-tree" else real(g, repo, *args))
    assert pu.run({}).message == "1 changed file(s) that no commit explains"
    monkeypatch.setattr(pu, "ask_git", real)
    monkeypatch.setattr(pu, "git_program", lambda: "")
    assert pu.run({}).message == "1 changed file(s) that no commit explains"


def test_the_fingerprint_is_the_one_of_git(tmp_path):
    for data in (b"", b"a\n", b"a\r\nb\n", bytes(range(256))):
        (tmp_path / "f").write_bytes(data)
        assert git(tmp_path, "hash-object", "--no-filters", "f") in explain.fingerprints(data, 40)
    assert len(explain.fingerprints(b"a\r\n", 40)) == 2 and all(len(x) == 64 for x in explain.fingerprints(b"a", 64))


def test_only_a_few_files_that_are_gone_are_looked_up(pc, monkeypatch):
    asked = []
    monkeypatch.setattr(explain, "MAX_GONE", 1)
    gone = [compare.Change(n, "gone", None, None) for n in ("one", "two")]
    explain.explain(pc, gone, Store().get, lambda repo, *args: asked.append(args[0]) or ask_git(GIT, repo, *args))
    assert asked.count("log") == 1


def test_an_odd_answer_is_no_commit(tmp_path):
    (tmp_path / ".git").mkdir()
    repo = explain.Repo(lambda folder, *args: "--output=x" if args[0] == "rev-parse" else "odd\tline\0100644 blob\tb\0", tmp_path)
    assert (repo.head, repo.pushed, repo.holds("b", b"x"), repo.took_out("b")) == ("", "", None, None)


def test_a_file_that_came_back_in_a_later_commit_and_then_vanished_is_not_known(pc):
    (pc / "old.txt").unlink()
    commit(pc)
    (pc / "old.txt").write_bytes(b"back\n")
    commit(pc, push=True)
    (pc / "old.txt").unlink()
    assert pu.run({}).details[0] == "Demo: old.txt is gone"
