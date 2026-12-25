"""The npm packages that are installed for all your projects, read from their folders. npm itself is asked once where they are, and not started again in every scan."""
from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path

from process_utils import could_not_look, run_hidden

KEEP = 6 * 3600                                       # after that npm is asked again where its folder is
_root = {"at": 0.0, "folder": None}


def root(clock=time.monotonic) -> Path | None:
    """The folder of npm, None when npm is not installed or gives no answer (that is said on the card)."""
    npm = shutil.which("npm")                         # npm.cmd on Windows: without its full name it is not found
    if not npm:
        return None
    if _root["folder"] is None or clock() - _root["at"] > KEEP:
        try:
            said = run_hidden([npm, "root", "-g"], capture_output=True, text=True, errors="replace", timeout=30).stdout.strip().splitlines()
        except Exception:
            said = []
        if not said or not os.path.isabs(said[-1]):
            could_not_look("the npm packages installed for all projects: npm did not say where they are")
            return None
        _root.update(at=clock(), folder=Path(said[-1]))
    return _root["folder"]


def folders() -> list:
    """Every folder that can hold such packages and is there: the one of npm, and the two usual ones, also when npm is gone."""
    found = [root(), Path(os.environ.get("APPDATA", "")) / "npm" / "node_modules", Path(os.environ.get("USERPROFILE", "")) / ".npm-global" / "lib" / "node_modules"]
    return list({os.path.normcase(f): f for f in found if f and f.is_absolute() and f.is_dir()}.values())


def packages(folder: Path) -> list:
    """The folder of each package in it. A name such as @scope/tool is a folder in a folder."""
    out = []
    try:
        for one in sorted(folder.iterdir()):
            if one.name.startswith("@") and one.is_dir():
                out += [p for p in sorted(one.iterdir()) if p.is_dir()]
            elif not one.name.startswith(".") and one.is_dir():
                out.append(one)
    except OSError:
        could_not_look(f"the npm packages in {folder}: the folder cannot be read")
    return out


def about(package: Path) -> dict | None:
    """What its package.json says; {} when it has none, None when it cannot be read."""
    try:
        data = json.loads((package / "package.json").read_text(encoding="utf-8-sig"))
        return data if isinstance(data, dict) else None
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return None


def name_of(package: Path) -> str:
    """The name by its folder: that is the one npm installed, whatever the package says about itself."""
    return f"{package.parent.name}/{package.name}" if package.parent.name.startswith("@") else package.name
