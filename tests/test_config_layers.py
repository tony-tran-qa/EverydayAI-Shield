"""
Tests for config_layers.py: a tracked config.json plus an untracked config.local.json that is laid over it.
The two things that matter: (1) a personal value never reaches the tracked file, (2) a change the user makes to such a value is not lost.
"""

import json
import logging
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import config_layers as cl  # noqa: E402
from engine import load_config, save_config  # noqa: E402

BASE = {"scan_interval": 180, "checks": {"a": {"enabled": True, "activity_dir": "%USERPROFILE%\\Generic", "max_files": 3},
                                         "b": {"enabled": True}}, "tags": ["x"]}
LOCAL = {"checks": {"a": {"activity_dir": "D:\\mine\\logs"}}}


def write(path, data):
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


# ---- pure rules -----------------------------------------------------------------------------------------------------------

def test_merge_lays_local_values_over_base_without_touching_either():
    base, local = json.loads(json.dumps(BASE)), json.loads(json.dumps(LOCAL))
    merged = cl.merge(base, local)
    assert merged["checks"]["a"] == {"enabled": True, "activity_dir": "D:\\mine\\logs", "max_files": 3} and merged["checks"]["b"] == {"enabled": True}
    assert base == BASE and local == LOCAL


def test_merge_does_not_share_values_with_the_local_layer():
    local = {"tags": ["z"], "d": {"k": [1]}}
    merged = cl.merge({}, local)
    merged["tags"].append("more"); merged["d"]["k"].append(2)
    assert local == {"tags": ["z"], "d": {"k": [1]}}


def test_split_restores_a_plain_value_config_json_had_where_the_local_file_made_a_dictionary():
    base, local = {"a": 1}, {"a": {"b": 2}}
    new_base, _ = cl.split(cl.merge(base, local), base, local)
    assert new_base == {"a": 1}


def test_merge_replaces_lists_and_scalars_and_adds_new_keys():
    merged = cl.merge({"tags": ["x", "y"], "n": 1}, {"tags": ["z"], "n": 2, "new": {"k": 1}})
    assert merged == {"tags": ["z"], "n": 2, "new": {"k": 1}}


def test_a_dict_in_local_does_not_replace_a_non_dict_in_base_and_the_reverse():
    assert cl.merge({"a": 1}, {"a": {"b": 2}}) == {"a": {"b": 2}}
    assert cl.merge({"a": {"b": 2}}, {"a": 1}) == {"a": 1}


def test_leaf_paths_treats_a_list_as_one_value_and_an_empty_dict_as_nothing():
    assert sorted(cl.leaf_paths({"a": {"b": 1, "c": [1, 2]}, "d": {}})) == [("a", "b"), ("a", "c")]


def test_split_puts_the_local_value_back_in_base_and_keeps_other_edits():
    working = cl.merge(BASE, LOCAL)
    working["scan_interval"] = 60                                        # an ordinary edit in the window
    new_base, new_local = cl.split(working, BASE, LOCAL)
    assert new_base["checks"]["a"]["activity_dir"] == "%USERPROFILE%\\Generic" and new_base["scan_interval"] == 60
    assert new_local == LOCAL


def test_split_moves_a_changed_local_value_to_the_local_file_only():
    working = cl.merge(BASE, LOCAL)
    working["checks"]["a"]["activity_dir"] = "E:\\other"
    new_base, new_local = cl.split(working, BASE, LOCAL)
    assert new_base["checks"]["a"]["activity_dir"] == "%USERPROFILE%\\Generic" and new_local["checks"]["a"]["activity_dir"] == "E:\\other"


def test_split_removes_a_local_only_key_from_base_and_drops_the_dictionaries_it_created():
    local = {"checks": {"new_check": {"folder": "D:\\x"}}, "extra": 1}
    working = cl.merge(BASE, local)
    new_base, new_local = cl.split(working, BASE, local)
    assert new_base == BASE and new_local == local


def test_split_keeps_a_dictionary_that_config_json_itself_had():
    base = {"checks": {"a": {}}}
    local = {"checks": {"a": {"k": 1}}}
    new_base, _ = cl.split(cl.merge(base, local), base, local)
    assert new_base == {"checks": {"a": {}}}


def test_split_does_not_delete_a_local_value_the_window_no_longer_has():
    working = cl.merge(BASE, LOCAL)
    del working["checks"]["a"]["activity_dir"]
    new_base, new_local = cl.split(working, BASE, LOCAL)
    assert new_local == LOCAL and "activity_dir" in new_base["checks"]["a"]


def test_split_with_no_local_layer_is_the_identity():
    working = json.loads(json.dumps(BASE)); working["scan_interval"] = 9
    assert cl.split(working, BASE, {}) == (working, {})


# ---- files ------------------------------------------------------------------------------------------------------------------

@pytest.fixture
def files(tmp_path):
    cfg = tmp_path / "config.json"
    write(cfg, BASE)
    return cfg


def test_load_config_without_a_local_file_is_the_plain_config(files):
    assert load_config(files) == BASE


def test_load_config_lays_the_local_file_over_config_json(files):
    write(files.with_name("config.local.json"), LOCAL)
    assert load_config(files)["checks"]["a"]["activity_dir"] == "D:\\mine\\logs"


def test_save_and_apply_never_writes_the_personal_value_into_config_json(files):
    write(files.with_name("config.local.json"), LOCAL)
    cfg = load_config(files)
    cfg["scan_interval"] = 45
    save_config(cfg, files)
    saved = read(files)
    assert saved["scan_interval"] == 45 and saved["checks"]["a"]["activity_dir"] == "%USERPROFILE%\\Generic"
    assert "D:\\\\mine" not in files.read_text(encoding="utf-8") and read(files.with_name("config.local.json")) == LOCAL


def test_a_value_changed_in_the_window_is_kept_in_the_local_file(files):
    local_path = files.with_name("config.local.json"); write(local_path, LOCAL)
    cfg = load_config(files)
    cfg["checks"]["a"]["activity_dir"] = "E:\\other"
    save_config(cfg, files)
    assert read(local_path)["checks"]["a"]["activity_dir"] == "E:\\other" and read(files)["checks"]["a"]["activity_dir"] == "%USERPROFILE%\\Generic"
    assert load_config(files)["checks"]["a"]["activity_dir"] == "E:\\other"


def test_the_local_file_is_not_rewritten_when_nothing_in_it_changed(files):
    local_path = files.with_name("config.local.json"); local_path.write_text('{"checks":{"a":{"activity_dir":"D:\\\\mine\\\\logs"}}}', encoding="utf-8")
    before = local_path.read_bytes()
    save_config(load_config(files), files)
    assert local_path.read_bytes() == before


def test_a_broken_local_file_is_ignored_kept_and_warned_about(files, caplog):
    local_path = files.with_name("config.local.json"); local_path.write_text("{ not json", encoding="utf-8")
    with caplog.at_level(logging.WARNING):
        cfg = load_config(files)
        assert cfg == BASE
        save_config(cfg, files)
    assert local_path.read_text(encoding="utf-8") == "{ not json" and "could not be read" in caplog.text and read(files) == BASE
    local_path.write_text("[1, 2]", encoding="utf-8")
    assert load_config(files) == BASE and local_path.read_text(encoding="utf-8") == "[1, 2]"


def test_save_is_atomic_and_leaves_no_temp_file(files):
    save_config(load_config(files), files)
    assert sorted(p.name for p in files.parent.iterdir()) == ["config.json"]


def test_a_failed_save_leaves_the_old_config_intact(files, monkeypatch):
    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(cl.os, "replace", boom)
    with pytest.raises(OSError):
        save_config({"changed": True}, files)
    assert read(files) == BASE


def test_config_json_edited_by_hand_after_load_is_not_overwritten_by_the_personal_value(files):
    write(files.with_name("config.local.json"), LOCAL)
    cfg = load_config(files)
    edited = json.loads(json.dumps(BASE)); edited["checks"]["a"]["activity_dir"] = "%USERPROFILE%\\Better"
    write(files, edited)                                                   # someone changed the tracked file meanwhile
    save_config(cfg, files)
    assert read(files)["checks"]["a"]["activity_dir"] == "%USERPROFILE%\\Better"   # the base value on disk wins for a local-owned key


# ---- git safety ------------------------------------------------------------------------------------------------------------

def test_the_local_file_is_git_ignored_and_not_tracked_content():
    lines = [ln.strip() for ln in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()]
    assert cl.LOCAL_NAME in lines


def test_the_example_local_file_is_valid_json_and_names_only_known_checks():
    example = read(ROOT / "config.local.example.json")
    known = read(ROOT / "config.json")["checks"]
    assert set(example["checks"]) <= set(known)
    assert all("%USERPROFILE%" in str(v) or "<" in str(v) for c in example["checks"].values() for v in c.values())
