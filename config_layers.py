"""
Config layers - a tracked, generic config.json plus an untracked, personal config.local.json next to it.

Why: config.json is committed, so it must hold nothing personal (folders on this PC, a user name). Some settings only make sense on one
PC (for example the AI Activity folder that EverydayAI-Handler writes). Those go in config.local.json, which is git-ignored, and are laid
over config.json when the Shield starts. Nothing in the program is hard-coded to a layer: load_config() returns the merged result and
save_config() decides where each value belongs, so a new setting (or a later SQLite / registry / managed-policy layer) is one more
source in `layers_for()`, not a change to the callers.

Rules (all of them tested in tests/core/test_config_layers.py):
  * merge: dictionaries are merged key by key; any other value (number, text, list) in the local file replaces the one in config.json.
    A key the local file does not mention keeps its config.json value.
  * the local file owns the values it names. "Save & Apply" never writes such a value into config.json: it stays what config.json had
    (or stays absent). If the user changes that value in the window, the new value is written to config.local.json instead.
  * the local file is only ever changed by that rule (or by hand). Unknown keys in it are kept. A local file that cannot be read is
    ignored with a warning and is never overwritten; while it is unreadable nothing personal can reach config.json, because nothing
    personal was loaded.
  * pure functions here (no file access) so the rules can be tested without a disk; the two file functions at the end are thin.
Standard library only. Python 3.9+.
"""

from __future__ import annotations

import copy
import json
import logging
import os
from pathlib import Path

LOCAL_NAME = "config.local.json"
_MISSING = object()
log = logging.getLogger(__name__)


# ---- pure rules ---------------------------------------------------------------------------------------------------------

def merge(base: dict, local: dict) -> dict:
    """`base` with `local` laid over it (a new dict; neither argument is changed)."""
    out = copy.deepcopy(base)
    for key, value in local.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def leaf_paths(local: dict, _prefix: tuple = ()) -> list:
    """The paths the local file owns: every non-dictionary value (a list is one value). An empty dictionary owns nothing."""
    paths = []
    for key, value in local.items():
        if isinstance(value, dict):
            paths += leaf_paths(value, _prefix + (key,))
        else:
            paths.append(_prefix + (key,))
    return paths


def _get(tree: dict, path: tuple):
    for key in path:
        if not isinstance(tree, dict) or key not in tree:
            return _MISSING
        tree = tree[key]
    return tree


def _put(tree: dict, path: tuple, value) -> None:
    """Set the value at `path`; _MISSING removes it (and creates nothing on the way)."""
    for key in path[:-1]:
        if not isinstance(tree.get(key), dict):
            if value is _MISSING:
                return
            tree[key] = {}
        tree = tree[key]
    if value is _MISSING:
        tree.pop(path[-1], None)
    else:
        tree[path[-1]] = copy.deepcopy(value)


def split(config: dict, base_on_disk: dict, local: dict) -> tuple:
    """Where each value of the working `config` (what the window edited) is saved: -> (new config.json content, new local content).
    Every value the local file owns goes back to what config.json already had (or is removed from it) and, if the window changed it,
    the changed value goes into the local content."""
    new_base, new_local = copy.deepcopy(config), copy.deepcopy(local)
    for path in leaf_paths(local):
        now = _get(config, path)
        if now is not _MISSING and now != _get(local, path):
            _put(new_local, path, now)                       # the user changed a local value: the local file keeps the change
        _put(new_base, path, _get(base_on_disk, path))       # config.json never receives it
    # a value missing from the working config is not removed from the local file: only a change of value moves it
    for path in leaf_paths(local):
        if _get(base_on_disk, path) is _MISSING:
            _drop_empty_parents(new_base, base_on_disk, path)
    return new_base, new_local


def _drop_empty_parents(tree: dict, base_on_disk: dict, path: tuple) -> None:
    """Remove the dictionaries that only held a local value and are empty now (never one config.json itself had)."""
    for depth in range(len(path) - 1, 0, -1):
        parent, had = _get(tree, path[:depth]), _get(base_on_disk, path[:depth])
        if parent != {}:
            break
        if had is _MISSING:
            _put(tree, path[:depth], _MISSING)
        else:
            if not isinstance(had, dict):
                _put(tree, path[:depth], had)                # config.json had a plain value there; the local file made it a dictionary
            break


# ---- files --------------------------------------------------------------------------------------------------------------

def local_path_for(config_path: Path) -> Path:
    return Path(config_path).with_name(LOCAL_NAME)


def read_json(path: Path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def write_json_atomic(path: Path, data: dict) -> None:
    """Write beside the target and swap it in, so a crash or a full disk cannot leave a half-written config."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def read_local(config_path: Path) -> dict:
    """The local layer ({} when there is none, or when it cannot be used: a warning is logged and the file is left as it is)."""
    path = local_path_for(config_path)
    if not path.is_file():
        return {}
    try:
        data = read_json(path)
    except (OSError, ValueError) as exc:
        log.warning("%s could not be read (%s: %s); it is ignored and left as it is", path.name, type(exc).__name__, exc)
        return {}
    if not isinstance(data, dict):
        log.warning("%s is not a JSON object; it is ignored and left as it is", path.name)
        return {}
    return data


def load(config_path: Path) -> dict:
    return merge(read_json(Path(config_path)), read_local(config_path))


def save(config: dict, config_path: Path) -> None:
    config_path = Path(config_path)
    local = read_local(config_path)
    if not local:
        write_json_atomic(config_path, config)
        return
    try:
        base_on_disk = read_json(config_path)
    except (OSError, ValueError):
        base_on_disk = {}
    new_base, new_local = split(config, base_on_disk, local)
    write_json_atomic(config_path, new_base)
    if new_local != local:
        write_json_atomic(local_path_for(config_path), new_local)
