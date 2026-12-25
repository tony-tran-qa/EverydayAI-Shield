"""state_file.py: what the Shield remembers is written whole or not at all, and a damaged file is kept."""
import json
import os
import threading
from pathlib import Path

import pytest

import state_file


def test_a_path_from_the_settings(monkeypatch, tmp_path):
    monkeypatch.setenv("SHIELD_TEST_PLACE", str(tmp_path))
    assert state_file.place("history\\x.json") == state_file.ROOT / "history" / "x.json"
    assert state_file.place(tmp_path / "a.json") == state_file.place("$SHIELD_TEST_PLACE/a.json") == tmp_path / "a.json"


def test_what_is_written_can_be_read_again_by_the_program_and_by_a_person(tmp_path):
    path = tmp_path / "new" / "folder" / "s.json"
    assert state_file.read(path, dict) is None
    assert state_file.write(path, {"name": "Tré", "n": [1]}) == path
    assert state_file.read(path, dict) == {"name": "Tré", "n": [1]} and path.read_text(encoding="utf-8").startswith('{\n "name": "Tré",')
    assert [p.name for p in path.parent.iterdir()] == ["s.json"]
    state_file.write(path, {"name": "Tré"}, indent=None, ensure_ascii=True)
    assert path.read_text(encoding="utf-8") == '{"name": "Tr\\u00e9"}'


def test_text_gets_the_line_ends_of_the_system_and_bytes_stay_as_they_are(tmp_path):
    assert state_file.save(tmp_path / "a", "1\n2\n").read_bytes() == f"1{os.linesep}2{os.linesep}".encode()
    assert state_file.save(tmp_path / "b", b"1\r\n2\n").read_bytes() == b"1\r\n2\n"
    assert state_file.save(tmp_path / "c", "\ud800").read_bytes() == b"?"


@pytest.mark.parametrize("held", ["", "{broken", "[]", "5", "null", '{"other": 1}', '{"seen": 5}', '{"seen": [[]]}'])
def test_a_damaged_file_counts_as_none_and_is_kept(tmp_path, held):
    path = tmp_path / "s.json"
    path.write_text(held, encoding="utf-8")
    assert state_file.read(path, lambda data: [name.lower() for name in data["seen"]]) is None
    assert not path.exists() and [p.read_text(encoding="utf-8") for p in tmp_path.glob("s.json.bad-*")] == [held]


def test_a_file_that_was_set_aside_before_is_not_written_over(tmp_path):
    kept = []
    for n in range(4):
        (tmp_path / "s.json").write_text(str(n), encoding="utf-8")
        kept.append(state_file.set_aside(tmp_path / "s.json"))
    assert [p.read_text(encoding="utf-8") for p in kept] == ["0", "1", "2", "3"] and len(set(kept)) == 4


def test_a_file_that_another_program_holds_stays_as_it_is(tmp_path, monkeypatch):
    """An antivirus that looks at the file for a moment must not cost the owner what he acknowledged."""
    path = state_file.write(tmp_path / "s.json", {"a": 1})

    def held(self, *a, **k):
        raise PermissionError(13, "in use")
    with monkeypatch.context() as m:
        m.setattr(Path, "read_text", held)
        with pytest.raises(PermissionError):
            state_file.read(path, dict)
    assert state_file.read(path, dict) == {"a": 1} and [p.name for p in tmp_path.iterdir()] == ["s.json"]


@pytest.mark.parametrize("step", ["os.fsync", "os.replace"])
def test_a_full_disk_leaves_the_old_file_and_nothing_else(tmp_path, monkeypatch, step):
    path = state_file.write(tmp_path / "s.json", {"a": 1})

    def full(*_a):
        raise OSError(28, "disk full")
    monkeypatch.setattr(step, full)
    with pytest.raises(OSError, match="disk full"):
        state_file.write(path, {"a": 2})
    assert json.loads(path.read_text(encoding="utf-8")) == {"a": 1} and [p.name for p in tmp_path.iterdir()] == ["s.json"]


def test_the_content_is_on_the_disk_before_it_takes_the_place_of_the_old_one(tmp_path, monkeypatch):
    done, sync, swap = [], os.fsync, os.replace
    monkeypatch.setattr("os.fsync", lambda n: done.append("disk") or sync(n))
    monkeypatch.setattr("os.replace", lambda a, b: done.append(Path(a).read_bytes()) or swap(a, b))
    state_file.save(tmp_path / "s", "x")
    assert done == ["disk", b"x"]


def test_two_that_write_at_the_same_moment_do_not_mix(tmp_path):
    texts = [letter * 200_000 for letter in "abcd"]
    errors = []

    def often(text):
        for _ in range(10):
            try:
                state_file.save(tmp_path / "s", text)
            except PermissionError:                                                # Windows refuses while the other one swaps: the file is still whole
                continue
            except OSError as exc:
                errors.append(exc)
    workers = [threading.Thread(target=often, args=(t,)) for t in texts]
    [w.start() for w in workers]
    [w.join() for w in workers]
    assert not errors and (tmp_path / "s").read_text() in texts and len(list(tmp_path.iterdir())) == 1


def test_nothing_else_in_the_program_swaps_a_file_in_by_itself():
    """One way to write a small file. The names here have a reason of their own: shared folders, or files that are handled in a special way."""
    own = {"state_file.py", "own_files.py", "logchain.py", "check_trust.py", "download_guard/store.py", "bulletins/feeds.py", "undo/store.py", "gate/registry.py", "gate/chained.py"}
    shared = ("tests/", "products/", "ai_sanity/", "ai_evidence/", "own_signature/")
    root = state_file.ROOT
    names = (p.relative_to(root).as_posix() for p in root.rglob("*.py"))
    found = {n for n in names if not n.startswith((".", "_", *shared)) and "/." not in n and "os.replace(" in (root / n).read_text(encoding="utf-8")}
    assert found <= own, f"use state_file.write: {sorted(found - own)}"
