import json
from pathlib import Path

import pytest

import build_info as b

C1, C2 = "a" * 40, "b" * 40


def make_git(base: Path, head: str, refs=None, packed=None):
    git = base / ".git"
    git.mkdir()
    (git / "HEAD").write_text(head + "\n")
    for name, commit in (refs or {}).items():
        (git / name).parent.mkdir(parents=True, exist_ok=True)
        (git / name).write_text(commit + "\n")
    if packed is not None:
        (git / "packed-refs").write_text(packed)
    return git


def test_branch_with_a_loose_ref(tmp_path):
    make_git(tmp_path, "ref: refs/heads/main", {"refs/heads/main": C1})
    got = b.source_version(tmp_path)
    assert got == {"commit": C1, "short": C1[:7], "branch": "main", "origin": "git"}
    assert b.describe(got) == f"{C1[:7]} (main)"


def test_branch_that_exists_only_in_packed_refs(tmp_path):
    make_git(tmp_path, "ref: refs/heads/feature/x", packed=f"# pack-refs with: peeled\n{C2} refs/heads/other\n^{C1}\n{C1} refs/heads/feature/x\n")
    got = b.source_version(tmp_path)
    assert got["commit"] == C1 and got["branch"] == "feature/x"


def test_loose_ref_wins_over_packed(tmp_path):
    make_git(tmp_path, "ref: refs/heads/main", {"refs/heads/main": C2}, packed=f"{C1} refs/heads/main\n")
    assert b.source_version(tmp_path)["commit"] == C2


def test_detached_head(tmp_path):
    make_git(tmp_path, C1)
    got = b.source_version(tmp_path)
    assert got["commit"] == C1 and got["branch"] == "" and b.describe(got) == f"{C1[:7]} (detached HEAD)"


def test_worktree_git_file_with_commondir(tmp_path):
    common = tmp_path / "main_repo" / ".git"
    (common / "worktrees" / "wt").mkdir(parents=True)
    (common / "refs" / "heads").mkdir(parents=True)
    (common / "refs" / "heads" / "topic").write_text(C2 + "\n")
    wt_git = common / "worktrees" / "wt"
    (wt_git / "HEAD").write_text("ref: refs/heads/topic\n")
    (wt_git / "commondir").write_text("../..\n")
    work = tmp_path / "work"
    work.mkdir()
    (work / ".git").write_text(f"gitdir: {wt_git}\n")
    got = b.source_version(work)
    assert got["commit"] == C2 and got["branch"] == "topic"


def test_relative_gitdir_file(tmp_path):
    real = tmp_path / "elsewhere"
    real.mkdir()
    (real / "HEAD").write_text(C1 + "\n")
    (tmp_path / ".git").write_text("gitdir: elsewhere\n")
    assert b.source_version(tmp_path)["commit"] == C1


@pytest.mark.parametrize("head", ["ref: refs/heads/../../etc/passwd", "ref: /etc/passwd", "ref: refs/heads/a b", "ref: nonsense", "zzzz", "", "ref: refs/heads/missing"])
def test_unusable_head_gives_not_available_and_never_raises(tmp_path, head):
    make_git(tmp_path, head)
    got = b.source_version(tmp_path)
    assert got["commit"] == "" and b.describe(got) == b.NOT_AVAILABLE


def test_a_ref_file_that_is_not_a_hash_is_ignored(tmp_path):
    make_git(tmp_path, "ref: refs/heads/main", {"refs/heads/main": "not a hash"})
    assert b.source_version(tmp_path)["commit"] == ""


def test_sha256_object_ids_are_accepted(tmp_path):
    make_git(tmp_path, "ref: refs/heads/main", {"refs/heads/main": "c" * 64})
    assert b.source_version(tmp_path)["short"] == "ccccccc"


def test_build_info_json_is_used_when_there_is_no_git_folder(tmp_path):
    (tmp_path / "build_info.json").write_text(json.dumps({"commit": C1, "branch": "main"}))
    got = b.source_version(tmp_path)
    assert got["origin"] == "build_info.json" and got["commit"] == C1 and b.describe(got) == f"{C1[:7]} (main)"


def test_git_folder_wins_over_build_info_json(tmp_path):
    make_git(tmp_path, C1)
    (tmp_path / "build_info.json").write_text(json.dumps({"commit": C2}))
    assert b.source_version(tmp_path)["commit"] == C1


@pytest.mark.parametrize("text", ["{bad json", "[]", json.dumps({"commit": "short"}), json.dumps({"commit": 5}), json.dumps({"commit": C1, "branch": 7}), ""])
def test_bad_build_info_json_is_not_available(tmp_path, text):
    (tmp_path / "build_info.json").write_text(text)
    assert b.source_version(tmp_path)["commit"] == ""


def test_nothing_at_all_is_not_available(tmp_path):
    got = b.source_version(tmp_path)
    assert got == {"commit": "", "short": "", "branch": "", "origin": ""} and b.describe(got) == b.NOT_AVAILABLE


def test_default_folder_is_the_folder_of_the_module():
    assert set(b.source_version()) == {"commit", "short", "branch", "origin"}


def test_a_very_long_branch_name_in_the_json_is_cut(tmp_path):
    (tmp_path / "build_info.json").write_text(json.dumps({"commit": C1, "branch": "x" * 500}))
    assert len(b.source_version(tmp_path)["branch"]) == 80


def test_a_ref_that_climbs_out_of_refs_is_refused_even_when_the_file_exists(tmp_path):
    git = make_git(tmp_path, "ref: refs/heads/../secret")
    (git / "refs" / "heads").mkdir(parents=True)
    (git / "refs" / "secret").write_text(C1 + "\n")           # what "refs/heads/../secret" would reach
    assert b.source_version(tmp_path)["commit"] == ""


def test_a_packed_ref_line_whose_first_word_is_not_a_hash_is_ignored(tmp_path):
    make_git(tmp_path, "ref: refs/heads/main", packed="zzzz refs/heads/main\n")
    assert b.source_version(tmp_path)["commit"] == ""
