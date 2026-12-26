"""undo/explain.py: a change that is exactly what the git history holds is known; everything else stays a question."""

import pytest

from project_files import ask_git
from undo import compare, explain
from undo.store import Store
from tests.support import load_check
from tests.support.git_project import GIT, commit, copy_of, git, needs_git

pu = load_check("project_undo")
pytestmark = needs_git


def pushed(folder):
    """A project with one pushed commit, and the place it was pushed to."""
    project, remote = folder / "Demo", folder / "remote.git"
    project.mkdir()
    remote.mkdir()
    git(remote, "init", "-q", "--bare")
    git(project, "init", "-q")
    for name in ("a.txt", "b.txt", "old.txt"):
        (project / name).write_bytes(name.encode() + b"\n")
    commit(project, "one")
    git(project, "remote", "add", "origin", "../remote.git")
    git(project, "push", "-q", "-u", "origin", "main")


@pytest.fixture
def pc(tmp_path, monkeypatch):
    """A project with one pushed commit, a starting point, and a place for the copies."""
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    folder = copy_of(pushed, tmp_path) / "Demo"
    monkeypatch.setattr(pu, "_folders", lambda config: ([folder], [], {".git"}))
    assert pu.run({}).message == "Nothing changed since your starting point"
    return folder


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


def settings(pc, name="config.json", **values):
    import json
    (pc / name).write_bytes(json.dumps(values, indent=1).encode())


@pytest.fixture
def conf(pc):
    """The owner's settings file is never the same as the one in git: he has a value of his own."""
    settings(pc, a={"x": 1, "y": [1]}, mine="git")
    commit(pc, push=True)
    settings(pc, a={"x": 1, "y": [1]}, mine="OWN")
    pu.action({})
    assert pu.run({}).message == "Nothing changed since your starting point"
    return pc


def test_a_settings_file_is_known_when_every_changed_setting_came_with_a_commit(conf):
    settings(conf, a={"x": 2, "new": {"z": True}}, mine="git")
    one = commit(conf)
    settings(conf, a={"x": 2, "new": {"z": True}}, mine="OWN")               # x changed, y is gone, new.z came; mine did not change
    r = pu.run({})
    assert r.message == "Every change is in your git history (1 file(s) since your starting point)" and f"Demo: in config.json every changed setting is as in your commit {one} (not pushed yet)" in r.details
    assert not any("exactly" in d for d in r.details)
    item, = pu.review_items({})
    assert dict(item.facts)["Known"] == f"Yes, every changed setting is as in your commit {one} (not pushed yet)"


def test_only_the_settings_that_no_commit_holds_are_named(conf):
    settings(conf, a={"x": 2, "y": [1]}, mine="git")
    commit(conf, push=True)
    settings(conf, a={"x": 2, "y": [1, 2]}, mine="OTHER SECRET")
    (conf / "a.txt").write_bytes(b"by hand\n")
    r = pu.run({})
    assert r.message == "2 changed file(s) that no commit explains" and r.details[:2] == ["Demo: a.txt is changed", "Demo: config.json is changed, 2 setting(s) that no commit holds: a.y, mine"]
    assert "SECRET" not in str(r.details) and [dict(i.facts)["Known"] for i in pu.review_items({})] == ["No commit holds this", "2 setting(s) that no commit holds: a.y, mine"]
    settings(conf, a={"x": 2, "y": [1], "p": 1, "q": 1, "r": 1, "s": 1, "t": 1}, mine="OWN")
    assert "5 setting(s) that no commit holds: a.p, a.q, a.r and 2 more" in pu.run({}).details[1]


def test_the_commit_that_explains_the_most_is_named(conf):
    settings(conf, a={"x": 2, "y": [1]}, mine="git")
    first = commit(conf, push=True)
    settings(conf, a={"x": 3, "y": [1]}, mine="git")
    second = commit(conf)
    for x, one in ((2, f"what you pushed, commit {first}"), (3, f"your commit {second} (not pushed yet)")):
        settings(conf, a={"x": x, "y": [1]}, mine="OWN")
        assert f"Demo: in config.json every changed setting is as in {one}" in pu.run({}).details


@pytest.mark.parametrize("now", [b'{"a": 1, "a": 2}', b"{", b"[1]", b"7", b'{"a": "\xff"}', b'{"b":1}', b"{" + b'"a":{' * 100000])
def test_what_cannot_be_told_is_not_known(now):
    held = '{"a": 2, "b": 1}'
    assert explain.settings_left('{"b": 1}', now.decode("utf-8", "replace"), held) is None


def test_values_are_told_apart_by_kind():
    for before, now in (("1", "true"), ("1", "1.0"), ("0", "false"), ("null", '""'), ("{}", "[]"), ("[1, 2]", "[2, 1]")):
        assert explain.settings_left(f'{{"a": {before}}}', f'{{"a": {now}}}', f'{{"a": {before}}}') == ["a"]
        assert explain.settings_left(f'{{"a": {before}}}', f'{{"a": {now}}}', f'{{"a": {now}}}') == []
    assert explain.settings_left('{"a": {"b": 1}, "c": 1}', '{"c": 1}', '{"a": {"b": 1}, "c": 1}') == ["a.b"]                    # taken out, but the commit has it


def test_only_small_settings_files_are_looked_into(conf, monkeypatch):
    settings(conf, a={"x": 2}, mine="git")
    settings(conf, name="other.txt", a=1)
    commit(conf, push=True)
    settings(conf, a={"x": 2}, mine="OWN")
    assert pu.run({}).message.startswith("Every change")
    monkeypatch.setattr(explain, "MAX_SETTINGS", 10)
    assert pu.run({}).details[0] == "Demo: config.json is changed"
    assert explain.Repo(lambda *a: "", conf).settings("other.txt", b"{}", b"{}") is None


def test_an_odd_answer_is_no_commit(tmp_path):
    (tmp_path / ".git").mkdir()
    repo = explain.Repo(lambda folder, *args: "--output=x" if args[0] == "rev-parse" else "odd\tline\0100644 blob\tb\0", tmp_path)
    assert (repo.head, repo.pushed, repo.holds("b", b"x"), repo.took_out(["b"])) == ("", "", None, {})


def test_a_file_that_came_back_in_a_later_commit_and_then_vanished_is_not_known(pc):
    (pc / "old.txt").unlink()
    commit(pc)
    (pc / "old.txt").write_bytes(b"back\n")
    commit(pc, push=True)
    (pc / "old.txt").unlink()
    assert pu.run({}).details[0] == "Demo: old.txt is gone"


# ---- what the history says, with the answers of git handed in

def _repo(commits, pushed="b" * 40, log="", waiting=None, blobs=None, asked=None):
    """`commits`: {commit: {path: blob}}."""
    def ask(_folder, command, *args):
        if asked is not None:
            asked.append((command, args))
        if command == "rev-parse":
            return {"HEAD^{commit}": "a" * 40, "@{upstream}^{commit}": pushed}[args[-1]]
        if command == "ls-tree":
            return "".join(f"100644 blob {sha}\t{path}\0" for path, sha in commits[args[-1]].items()) + "160000 commit " + "c" * 40 + "\tpart\0odd\0"
        return {"cat-file": (blobs or {}).get(args[-1]), "log": log, "rev-list": waiting}[command]
    return explain.Repo(ask, None)


HEAD, PUSHED = "a" * 40, "b" * 40


def test_what_was_pushed_is_named_first_and_one_commit_is_looked_at_once():
    sha = next(iter(explain.fingerprints(b"x\n", 40)))
    repo = _repo({HEAD: {"f": sha}, PUSHED: {"f": sha}})
    assert repo.holds("f", b"x\n") == explain.Known(PUSHED, True) and repo.holds("f", b"y\n") is repo.holds("part", b"") is repo.holds("odd", b"") is None
    assert _repo({HEAD: {"f": sha}, PUSHED: {}}).holds("f", b"x\n") == explain.Known(HEAD, False)
    assert len(_repo({HEAD: {"f": sha}}, pushed=HEAD)._trees) == 1 and _repo({HEAD: {"f": sha}}, pushed="").holds("f", b"x\n") == explain.Known(HEAD, False)


GONE = {HEAD: {"f": "1" * 40}, PUSHED: {"f": "1" * 40, "gone": "2" * 40}}
TOOK = "\x01" + "d" * 40 + "\0\ngone\0other\0"


@pytest.mark.parametrize("path, log, waiting, known", [("gone", TOOK, "", ("d" * 40, True)), ("gone", TOOK, "e" * 40 + "\n" + "d" * 40, ("d" * 40, False)), ("gone", TOOK, None, ("d" * 40, False)), ("gone", "", "", None), ("gone", "\x01odd\0\ngone\0", "", None),
                                                    ("f", TOOK.replace("gone", "f"), "", None), ("gone", "\x01" + "e" * 40 + "\0\ngone\0" + TOOK, "", ("e" * 40, True))])
def test_which_commit_took_a_file_out(path, log, waiting, known):
    got = _repo(GONE, log=log, waiting=waiting).took_out([path])
    assert got == ({path: explain.Known(*known)} if known else {})


def test_many_files_are_one_question_and_a_line_is_never_too_long_for_windows():
    """It was one git for each file once: 182 programs and 17 seconds in every scan after the tests were moved."""
    asked = []
    _repo(GONE, log=TOOK, waiting="", asked=asked).took_out([f"folder/file_{n}.py" for n in range(150)])
    assert [c for c, _a in asked if c in ("log", "rev-list")] == ["log"]
    asked.clear()
    names = [f"{n:04d}" + "x" * 200 for n in range(500)] + ["y" * 30000]
    _repo(GONE, asked=asked).took_out(names)
    lines = [a for c, a in asked if c == "log"]
    assert len(lines) > 4 and all(sum(len(x) + 3 for x in a) < 32000 for a in lines) and [x.removeprefix(":(literal)") for a in lines for x in a[a.index("--") + 1:]] == names


def test_the_commit_that_explains_the_most_settings_is_named():
    blobs = {"1" * 40: '{"a": 2, "b": 1, "c": 1}', "2" * 40: '{"a": 2, "b": 2, "c": 1}'}
    repo = _repo({HEAD: {"s.JSON": "2" * 40}, PUSHED: {"s.JSON": "1" * 40}}, blobs=blobs)
    before, now = b'{"a": 1, "b": 1, "c": 1}', b'{"a": 2, "b": 2, "c": 2}'
    assert repo.settings("s.JSON", before, now) == (explain.Known(HEAD, False), ["c"])
    assert repo.settings("s.txt", before, now) is repo.settings("other.json", before, now) is repo.settings("s.JSON", before, b"{") is None


def test_outside_a_git_folder_git_is_not_asked(tmp_path):
    asked = []
    assert explain.explain(tmp_path, [compare.Change("a/b.txt", "gone", None, None)], None, lambda *a: asked.append(a)) == ({}, {}) and asked == []


def test_git_is_asked_in_the_folder_it_belongs_to_and_an_answer_that_fails_explains_nothing(tmp_path):
    (tmp_path / "own" / ".git").mkdir(parents=True)
    (tmp_path / ".git").mkdir()
    asked = []

    def ask(folder, command, *args):
        asked.append((folder, command, args[-1]))
        if command == "log" and folder == tmp_path:
            raise OSError("git gave no answer")
        return {"rev-parse": HEAD, "log": "\x01" + "d" * 40 + "\0\ndeep/x\0"}.get(command, "")
    gone = [compare.Change(p, "gone", None, None) for p in ("top", "own/deep/x", "own/y")]
    known, _parts = explain.explain(tmp_path, gone, None, ask)
    assert known == {"own/deep/x": explain.Known("d" * 40, True)}
    assert [(f, last) for f, c, last in asked if c == "log"] == [(tmp_path, ":(literal)top"), (tmp_path / "own", ":(literal)own/y".replace("own/", ""))]
    assert len([1 for _f, c, _a in asked if c == "rev-parse"]) == 4                      # two folders, each looked at once


def test_a_settings_file_over_the_limit_is_not_compared(monkeypatch):
    asked = []
    repo = _repo({HEAD: {"s.json": "2" * 40}}, pushed="", blobs={"2" * 40: '{"a": 2}'}, asked=asked)
    monkeypatch.setattr(explain, "MAX_SETTINGS", 8)
    assert repo.settings("s.json", b'{"a": 1}', b'{"a": 2}') == (explain.Known(HEAD, False), [])
    asked.clear()
    assert repo.settings("s.json", b'{"a": 1} ', b'{"a": 2}') is repo.settings("s.json", b'{"a": 1}', b'{"a": 2} ') is None and asked == []


def test_an_empty_group_and_the_order_in_a_value_are_told_apart_from_a_change():
    assert explain.settings_left('{"a": {}, "b": {"y": 1, "x": [{"q": 1, "p": 2}]}}', '{"a": {"n": 1}, "b": {"x": [{"p": 2, "q": 1}], "y": 1}}', '{"a": {}}') == ["a", "a.n"]
