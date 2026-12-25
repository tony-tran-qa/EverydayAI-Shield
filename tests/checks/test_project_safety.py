"""project_safety: vanished files, a lost git history, and work that exists on this PC only. Uses real git in temporary folders."""
import json
import os
import shutil
import subprocess
import types

import pytest
from tests.support import load_check
from tests.support.git_project import WHEN, commit, copy_of, git, needs_git

ps = load_check("project_safety")
NOW = float(WHEN)
DAY = 86400


def fill(folder, count, prefix="f", when=NOW):
    for n in range(count):
        path = folder / f"{prefix}{n}.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x" * (n + 1))
        os.utime(path, (when, when))


@pytest.fixture
def pc(tmp_path, monkeypatch):
    """One project folder, looked at by the check in place of Shield's own."""
    folder = tmp_path / "Demo"
    folder.mkdir()
    monkeypatch.setattr(ps, "ROOT", folder)
    clock = types.SimpleNamespace(now=NOW)
    monkeypatch.setattr(ps.time, "time", lambda: clock.now)
    cfg = {"state_file": str(tmp_path / "state.json")}
    box = types.SimpleNamespace(folder=folder, clock=clock, cfg=cfg, config={"checks": {ps.CHECK_ID: cfg}}, state=tmp_path / "state.json")
    box.run = lambda: ps.run(box.config)
    box.ack = lambda: ps.acknowledge(box.config)
    return box


def bad(result):
    return [d[4:] for d in result.details if d.startswith("[~] ")]


# ---- vanished files

def test_the_first_run_only_records(pc):
    fill(pc.folder, 30)
    r = pc.run()
    assert r.status == "PASS" and "project Demo: 30 files, recorded for the first time" in r.details and len(json.loads(pc.state.read_text())["folders"][str(pc.folder)]["files"]) == 30
    assert "recorded" not in " ".join(pc.run().details)


def drop(pc, count, prefix="f"):
    for n in range(count):
        (pc.folder / f"{prefix}{n}.txt").unlink()


@pytest.mark.parametrize("total, gone, warns", [(100, 20, True), (100, 19, False), (200, 20, True), (201, 20, False), (20, 20, True)])
def test_how_many_make_a_warning(pc, total, gone, warns):
    fill(pc.folder, total)
    pc.run()
    drop(pc, gone)
    r = pc.run()
    assert (r.status == "WARN") is warns
    if warns:
        assert bad(r)[0].startswith(f"project Demo: {gone} files vanished within an hour, most of them from the folder itself: f0.txt, f1.txt, f10.txt and {gone - 3} more. git can bring back 0; {gone} are")


def test_the_numbers_are_settings(pc):
    fill(pc.folder, 10)
    pc.cfg.update(vanished_files=2, vanished_percent=30)
    pc.run()
    drop(pc, 2)
    assert pc.run().status == "PASS"
    (pc.folder / "f5.txt").unlink()
    assert pc.run().status == "WARN"


def test_slow_deleting_adds_up_within_the_hour_and_not_after(pc):
    fill(pc.folder, 100)
    pc.run()
    drop(pc, 12)
    assert pc.run().status == "PASS"
    pc.clock.now += 3000
    fill(pc.folder, 100)
    drop(pc, 12)
    for n in range(20, 30):
        (pc.folder / f"f{n}.txt").unlink()
    assert "22 files vanished" in bad(pc.run())[0]


def test_an_hour_later_the_count_starts_again(pc):
    fill(pc.folder, 100)
    pc.run()
    drop(pc, 12)
    pc.run()
    pc.clock.now += 3600
    for n in range(20, 30):
        (pc.folder / f"f{n}.txt").unlink()
    assert pc.run().status == "PASS"


def test_the_warning_stays_until_the_files_are_back_or_accepted(pc):
    fill(pc.folder, 40)
    pc.run()
    drop(pc, 30)
    pc.run()
    pc.clock.now += 5 * DAY
    assert "30 files vanished" in bad(pc.run())[0]
    fill(pc.folder, 10)
    assert "20 files vanished" in bad(pc.run())[0]
    assert len(pc.ack()) == 1 and pc.run().status == "PASS" and pc.ack() == []
    fill(pc.folder, 40)
    pc.run()
    drop(pc, 30)
    assert pc.run().status == "WARN"
    fill(pc.folder, 40)
    assert pc.run().status == "PASS"


def test_moved_files_have_not_vanished(pc):
    fill(pc.folder, 40)
    pc.run()
    (pc.folder / "sub").mkdir()
    for n in range(40):
        (pc.folder / f"f{n}.txt").rename(pc.folder / "sub" / f"f{n}.txt")
    assert pc.run().status == "PASS"
    assert ps.vanished({"a/x": 1, "b/x": 1, "c/y": 2}, {"d/x": 1, "d/y": 3}, []) in ({"b/x": 1, "c/y": 2}, {"a/x": 1, "c/y": 2})


def test_folders_that_tools_make_again_do_not_count(pc):
    fill(pc.folder, 5)
    fill(pc.folder, 40, "node_modules/x")
    fill(pc.folder, 40, "Build/x")
    pc.cfg["skip_folders"] = ["build"]
    assert "project Demo: 5 files, recorded for the first time" in pc.run().details


def test_a_subfolder_that_cannot_be_read_is_not_gone(pc, monkeypatch):
    fill(pc.folder, 5)
    fill(pc.folder, 40, "sub/x")
    pc.run()
    real = os.scandir

    def scandir(path):
        if str(path).endswith("sub"):
            raise PermissionError
        return real(path)
    monkeypatch.setattr(ps.os, "scandir", scandir)
    r = pc.run()
    assert r.status == "PASS" and "not checked: project Demo/sub" in r.details
    monkeypatch.setattr(ps.os, "scandir", real)
    shutil.rmtree(pc.folder / "sub")
    assert "40 files vanished within an hour, most of them from sub:" in bad(pc.run())[0]


def test_a_link_to_a_folder_is_not_followed(pc, tmp_path):
    fill(tmp_path / "other", 3)
    try:
        os.symlink(tmp_path / "other", pc.folder / "link", target_is_directory=True)
    except OSError:
        pytest.skip("links are not allowed here")
    assert ps.listing(pc.folder, ps.SKIP)[0] == {}


def test_a_very_large_folder_is_not_judged(pc, monkeypatch):
    fill(pc.folder, 40)
    pc.run()
    monkeypatch.setattr(ps, "MAX_FILES", 5)
    drop(pc, 30)
    r = pc.run()
    assert r.status == "PASS" and any("more than 5 files" in d for d in r.details)
    monkeypatch.setattr(ps, "MAX_FILES", 10)
    assert ps.listing(pc.folder, ps.SKIP)[2] is True
    monkeypatch.setattr(ps, "MAX_FILES", 9)
    assert ps.listing(pc.folder, ps.SKIP)[2] is False and len(ps.listing(pc.folder, ps.SKIP)[0]) == 9
    monkeypatch.setattr(ps, "MAX_FILES", 10)
    assert "30 files vanished" in bad(pc.run())[0]


def test_the_whole_folder_is_gone(pc, tmp_path):
    fill(pc.folder, 5)
    pc.run()
    pc.folder.rename(tmp_path / "away")
    assert bad(pc.run()) == ["project Demo: the whole folder is gone, or its drive is not connected (5 files before)"]
    pc.ack()
    assert pc.run().status == "PASS"
    (tmp_path / "away").rename(pc.folder)
    assert pc.run().status == "PASS"
    pc.folder.rename(tmp_path / "away")
    assert pc.run().status == "WARN"


def test_a_file_like_one_that_was_always_there_has_not_moved():
    assert ps.vanished({"a/x": 0, "b/x": 0}, {"b/x": 0}, []) == {"a/x": 0}


def test_a_file_that_came_back_does_not_count(pc):
    fill(pc.folder, 100)
    pc.run()
    drop(pc, 12)
    pc.run()
    fill(pc.folder, 100)
    for n in range(20, 30):
        (pc.folder / f"f{n}.txt").unlink()
    assert pc.run().status == "PASS"


def test_accepted_at_once_stays_accepted(pc):
    fill(pc.folder, 40)
    pc.run()
    drop(pc, 30)
    assert pc.run().status == "WARN" and pc.ack() and pc.run().status == "PASS"


def test_what_you_accepted_survives_a_failed_look(pc, monkeypatch):
    fill(pc.folder, 1)
    pc.run()
    state = json.loads(pc.state.read_text())
    pc.state.write_text(json.dumps({**state, "acknowledged": ["file|x"]}))
    with monkeypatch.context() as m:
        m.setattr(ps.os, "scandir", lambda p: (_ for _ in ()).throw(PermissionError()))
        pc.run()
    assert json.loads(pc.state.read_text())["acknowledged"] == ["file|x"]
    pc.run()
    assert json.loads(pc.state.read_text())["acknowledged"] == []


# ---- git

def pushed(folder):
    """Forty files, committed and pushed."""
    fill(folder / "Demo", 40)
    git(folder, "init", "-q", "--bare", "far.git")
    git(folder / "Demo", "init", "-q")
    git(folder / "Demo", "remote", "add", "origin", "../far.git")
    commit(folder / "Demo", "one", push=True)


@pytest.fixture
def repo(pc, tmp_path):
    copy_of(pushed, tmp_path)
    return pc


@needs_git
def test_saved_work_is_a_pass(repo):
    r = repo.run()
    assert r.status == "PASS" and "project Demo: everything is committed, everything is pushed" in r.details


@needs_git
def test_what_git_can_bring_back_is_said(repo):
    fill(repo.folder, 5, "new", NOW)
    repo.run()
    drop(repo, 30)
    drop(repo, 5, "new")
    assert bad(repo.run())[0].endswith("git can bring back 30; 5 are not in the last commit")


@needs_git
def test_another_branch_or_commit_takes_nothing_away(repo):
    git(repo.folder, "checkout", "-q", "-b", "small")
    git(repo.folder, "rm", "-q", *[f"f{n}.txt" for n in range(30)])
    git(repo.folder, "commit", "-q", "-m", "less")
    git(repo.folder, "checkout", "-q", "-")
    repo.run()
    git(repo.folder, "checkout", "-q", "small")
    assert not any("vanished" in d for d in repo.run().details)
    git(repo.folder, "checkout", "-q", "-")
    repo.run()
    git(repo.folder, "checkout", "-q", "small")
    fill(repo.folder, 1, "x")
    for n in range(30, 40):
        (repo.folder / f"f{n}.txt").unlink()
    repo.cfg.update(vanished_files=5)
    assert "10 files vanished" in bad(repo.run())[0]


@needs_git
def test_work_that_was_not_committed_for_days(repo):
    repo.run()
    fill(repo.folder, 2, "new", NOW)
    (repo.folder / "f0.txt").write_text("changed")
    os.utime(repo.folder / "f0.txt", (NOW - DAY, NOW - DAY))
    r = repo.run()
    assert r.status == "PASS" and "project Demo: 3 file(s) not committed, everything is pushed" in r.details
    repo.clock.now += 3 * DAY - 1
    assert bad(repo.run()) == ["project Demo: 1 changed or new file(s) are not committed, the oldest for 3 days: f0.txt"]
    repo.clock.now += 1
    assert bad(repo.run()) == ["project Demo: 3 changed or new file(s) are not committed, the oldest for 4 days: f0.txt, new0.txt, new1.txt"]
    assert len(repo.ack()) == 1 and repo.run().status == "PASS" and any(d.startswith("acknowledged: project Demo: 3 changed") for d in repo.run().details)
    fill(repo.folder, 1, "later", NOW)
    assert bad(repo.run()) == ["project Demo: 1 changed or new file(s) are not committed, the oldest for 3 days: later0.txt"]
    git(repo.folder, "add", ".")
    assert "1 changed" in bad(repo.run())[0]
    git(repo.folder, "commit", "-q", "-m", "two", when=repo.clock.now)
    assert repo.run().status == "PASS" and json.loads(repo.state.read_text())["acknowledged"] == []


@needs_git
def test_commits_that_were_not_pushed_for_days(repo):
    fill(repo.folder, 1, "new")
    short = commit(repo.folder, "two", when=NOW - 5 * DAY)
    assert bad(repo.run()) == [f"project Demo: 1 commit(s) are not pushed, the oldest for 5 days: {short}"]
    git(repo.folder, "push", "-q", "origin", "HEAD:main")
    assert repo.run().status == "PASS"


@needs_git
def test_ignored_files_are_not_unsaved_work_and_a_project_without_a_copy_elsewhere_is_a_note(pc):
    fill(pc.folder, 2, when=NOW - 9 * DAY)
    git(pc.folder, "init", "-q")
    (pc.folder / ".gitignore").write_text("f*.txt\n")
    git(pc.folder, "add", ".gitignore")
    git(pc.folder, "commit", "-q", "-m", "one", when=NOW - 9 * DAY)
    r = pc.run()
    assert r.status == "PASS" and "project Demo: everything is committed, git knows no copy outside this PC" in r.details


@needs_git
def test_a_project_with_no_commit_yet(pc):
    fill(pc.folder, 2, when=NOW - 9 * DAY)
    git(pc.folder, "init", "-q")
    assert "2 changed or new file(s) are not committed, the oldest for 9 days" in bad(pc.run())[0]


@needs_git
def test_the_git_history_is_gone(repo):
    repo.run()
    (repo.folder / ".git").rename(repo.folder.parent / "kept")
    assert bad(repo.run()) == ["project Demo: the git history (.git folder) is gone"] == bad(repo.run())
    assert repo.ack() and repo.run().status == "PASS"


@needs_git
def test_projects_directly_inside_the_folder(pc):
    one = pc.folder / "one"
    fill(one, 30, when=NOW - 9 * DAY)
    git(one, "init", "-q")
    pc.run()
    assert "project Demo/one: 30 changed" in bad(pc.run())[0]
    git(one, "add", ".")
    git(one, "commit", "-q", "-m", "x")
    pc.run()
    one.rename(pc.folder.parent / "away")
    said = bad(pc.run())
    assert len(said) == 1 and "30 files vanished within an hour, most of them from one:" in said[0]


@needs_git
def test_git_is_asked_without_running_anything_of_the_project(repo, monkeypatch):
    seen, real = [], ps.project_files.run_hidden
    monkeypatch.setenv("GIT_DIR", "somewhere")
    monkeypatch.setattr(ps.project_files, "run_hidden", lambda args, **kw: seen.append((args, kw)) or real(args, **kw))
    assert repo.run().status == "PASS"
    assert seen and all(a[1:4] == ["--no-optional-locks", "-c", "core.fsmonitor=false"] and "GIT_DIR" not in kw["env"] and kw["timeout"] for a, kw in seen)
    assert {a[6] for a, _kw in seen} <= {"rev-parse", "diff-files", "diff-index", "ls-files", "remote", "log", "ls-tree"}


@needs_git
def test_a_copied_or_restored_project_is_not_unsaved_work(repo, tmp_path):
    for n in range(40):                                                            # every file has a new time, as after a restore
        os.utime(repo.folder / f"f{n}.txt", (NOW - 9 * DAY, NOW - 9 * DAY))
    assert "project Demo: everything is committed, everything is pushed" in repo.run().details
    (repo.folder / "f3.txt").write_text("xxxz")                                    # as long as before, other content
    os.utime(repo.folder / "f3.txt", (NOW - 9 * DAY, NOW - 9 * DAY))
    (repo.folder / "f5.txt").write_bytes(b"xxxxxx\r\n")
    os.utime(repo.folder / "f5.txt", (NOW - 9 * DAY, NOW - 9 * DAY))
    assert bad(repo.run()) == ["project Demo: 2 changed or new file(s) are not committed, the oldest for 9 days: f3.txt, f5.txt"]


@needs_git
def test_only_what_git_has_word_for_word_is_unchanged(repo, monkeypatch):
    ask = lambda *names: ps.really_changed(ps.git_program(), repo.folder, names)
    assert ask() == [] and ask("f0.txt", "f1.txt") == []
    assert ask("never.txt") == ["never.txt"]                                       # git does not know it
    (repo.folder / "f2.txt").unlink()
    (repo.folder / "f3.txt").unlink()
    (repo.folder / "f3.txt").mkdir()
    (repo.folder / "f4.txt").write_text("other")
    assert ask("f1.txt", "f2.txt", "f3.txt", "f4.txt") == ["f2.txt", "f3.txt", "f4.txt"]
    monkeypatch.setattr(ps.project_files, "MAX_COMPARED", 3)                       # f0 has one byte, f1 two: then nothing is left to compare with
    assert ask("f0.txt", "f1.txt", "f5.txt") == ["f5.txt"]
    monkeypatch.setattr(ps.project_files, "ask_git", lambda *a: None)
    with pytest.raises(OSError):
        ask("f0.txt")


@needs_git
def test_line_ends_that_git_stores_in_another_way_are_no_change(repo):
    (repo.folder / "text.txt").write_bytes(b"one\ntwo\n")
    commit(repo.folder, push=True)
    (repo.folder / "text.txt").write_bytes(b"one\r\ntwo\r\n")
    assert "project Demo: everything is committed, everything is pushed" in repo.run().details


@needs_git
@pytest.mark.skipif(os.name == "nt", reason="Windows has no such right")
def test_a_file_that_may_be_run_now_is_a_change(repo):
    os.chmod(repo.folder / "f0.txt", 0o755)
    assert ps.really_changed(ps.git_program(), repo.folder, ["f0.txt"]) == ["f0.txt"]


@needs_git
def test_the_index_and_the_files_stay_as_they_are(repo):
    (repo.folder / "f0.txt").write_text("changed")
    index = repo.folder / ".git" / "index"
    before = (index.read_bytes(), index.stat().st_mtime_ns, (repo.folder / "f0.txt").read_text())
    repo.run()
    assert before == (index.read_bytes(), index.stat().st_mtime_ns, (repo.folder / "f0.txt").read_text())


def test_git_comes_from_path_and_never_from_the_folder(tmp_path, monkeypatch):
    name = "git.exe" if os.name == "nt" else "git"
    (tmp_path / name).write_text("")
    monkeypatch.chdir(tmp_path)
    assert ps.git_program({"PATH": os.pathsep.join(["", ".", "nothing"])}) == "" and ps.git_program({}) == ""
    assert ps.git_program({"PATH": str(tmp_path)}) == str(tmp_path / name)


def test_without_git_and_when_git_fails(pc, monkeypatch):
    fill(pc.folder, 2)
    assert "project Demo: not in git, so vanished files can only come from the Recycle Bin or a backup" in pc.run().details
    (pc.folder / ".git").mkdir()
    monkeypatch.setattr(ps, "git_program", lambda env=None: "")
    assert "project Demo: git is not on this PC, so its state is not checked" in pc.run().details
    monkeypatch.setattr(ps, "git_program", lambda env=None: "git")
    for answer, reason in ((types.SimpleNamespace(returncode=128, stdout=""), "git gave no answer"), (subprocess.TimeoutExpired("git", 1), "TimeoutExpired"), (FileNotFoundError(), "FileNotFoundError")):
        def run(*_a, answer=answer, **_k):
            if isinstance(answer, Exception):
                raise answer
            return answer
        monkeypatch.setattr(ps.project_files, "run_hidden", run)
        r = pc.run()
        assert r.status == "PASS" and f"not checked: the git state of project Demo ({reason})" in r.details


# ---- folders, state, results

def test_which_folders(pc, tmp_path, monkeypatch):
    more = tmp_path / "More"
    fill(more, 1)
    monkeypatch.setenv("MY_PLACE", str(more))
    text = "%MY_PLACE%" if os.name == "nt" else "$MY_PLACE"
    pc.cfg["folders"] = [text, str(more), "", "\\\\server\\share", "//server/share", str(tmp_path / "none")]
    r = pc.run()
    assert "3 project folder(s)" in r.message and sum(d.startswith("project More: 1 files") for d in r.details) == 1
    assert sum("(a network folder)" in d for d in r.details) == 2 and "not checked: project none (the folder was not found)" in r.details


def test_a_damaged_state_is_kept_aside(pc):
    fill(pc.folder, 1)
    for text in ("{", "[]", '{"folders": {"x": {}}, "acknowledged": []}'):
        pc.state.write_text(text)
        assert pc.run().status == "PASS"
    assert list(pc.state.parent.glob("state.json.bad-*"))


def test_nothing_is_written_when_nothing_changed(pc):
    fill(pc.folder, 3)
    pc.run()
    before = pc.state.stat().st_mtime_ns
    pc.clock.now += 100
    pc.run()
    assert pc.state.stat().st_mtime_ns == before


def test_errors(pc, monkeypatch):
    fill(pc.folder, 3)
    pc.run()
    kept = pc.state.read_text()
    monkeypatch.setattr(ps.os, "scandir", lambda p: (_ for _ in ()).throw(PermissionError()))
    assert pc.run().status == "ERROR" and pc.state.read_text() == kept
    monkeypatch.setattr(ps, "look", lambda cfg: (_ for _ in ()).throw(OSError()))
    assert pc.run().status == "ERROR"
    monkeypatch.undo()


def test_settings_reach_the_result(pc):
    fill(pc.folder, 1)
    assert pc.run().severity == "HIGH"
    pc.cfg["severity"] = "LOW"
    assert pc.run().severity == "LOW"


# ---- several projects in one folder, with a stand-in for git

@pytest.fixture
def many(pc, monkeypatch):
    """`many.heads`: {project: commit}, `many.trees`: {commit: its files}, `many.fails`: the projects git gives no answer for."""
    pc.heads, pc.trees, pc.fails, pc.commits = {}, {}, set(), []
    monkeypatch.setattr(ps, "git_program", lambda: "git")
    monkeypatch.setattr(ps, "tree", lambda _g, _r, commit: set(pc.trees.get(commit, ())))

    def ask(_git, repo):
        if repo.name in pc.fails:
            raise OSError("git gave no answer")
        return {"head": pc.heads.get(repo.name, "h"), "open": [], "commits": pc.commits, "remote": True}
    monkeypatch.setattr(ps, "look_repo", ask)

    def project(name, files=0):
        (pc.folder / name / ".git").mkdir(parents=True)
        fill(pc.folder / name, files)
    pc.project = project
    return pc


def test_what_another_commit_of_an_inner_project_took_away_has_not_vanished(many):
    many.project("one", 40)
    many.project("two", 40)
    many.heads, many.trees = {"one": "a", "two": "a"}, {"a": [f"f{n}.txt" for n in range(40)], "b": []}
    many.run()
    shutil.rmtree(many.folder / "one")
    many.project("one", 1)
    many.heads["one"] = "b"
    assert many.run().status == "PASS"
    for n in range(30):
        (many.folder / "two" / f"f{n}.txt").unlink()
    r = many.run()
    assert len(bad(r)) == 1 and "30 files vanished within an hour, most of them from two: two/f0.txt" in bad(r)[0] and "git can bring back 30; 0 are not" in bad(r)[0]


def test_an_inner_project_that_went_as_a_whole_and_one_that_lost_its_history(many):
    for name in ("one", "two", "three"):
        many.project(name, 2)
    many.run()
    shutil.rmtree(many.folder / "one")
    shutil.rmtree(many.folder / "two" / ".git")
    assert bad(many.run()) == ["project Demo/two: the git history (.git folder) is gone"] and "one" not in json.loads(many.state.read_text())["folders"][str(many.folder)]["heads"]
    many.ack()
    assert many.run().status == "PASS"


def test_only_the_first_projects_are_asked_about_and_that_is_said(many, monkeypatch):
    monkeypatch.setattr(ps, "MAX_REPOS", 2)
    for name in ("one", "two"):
        many.project(name, 1)
    assert not [d for d in many.run().details if "git was asked" in d]
    many.project("three", 1)
    many.fails = {"one"}
    r = many.run()
    assert "project Demo: git was asked about the first 2 of 3 projects in it" in r.details and "not checked: the git state of project Demo/one (git gave no answer)" in r.details


@pytest.mark.parametrize("age, warns", [(3 * DAY - 1, False), (3 * DAY, True)])
def test_a_commit_counts_from_the_day_that_is_set(many, age, warns):
    many.project("one", 1)
    many.cfg["work_days"] = 3
    many.commits = [("c" * 40, int(NOW) - age)]
    r = many.run()
    assert (r.status == "WARN") is warns and "project Demo/one: everything is committed, 1 commit(s) not pushed" in r.details
    assert not warns or bad(r) == ["project Demo/one: 1 commit(s) are not pushed, the oldest for 3 days: ccccccc"]


def test_no_folder_at_all_is_no_pass(pc, monkeypatch):
    monkeypatch.setattr(ps, "folders", lambda _cfg: ([], ["not checked: a network folder"]))
    r = pc.run()
    assert (r.status, r.details) == ("SKIP", ["not checked: a network folder"])
