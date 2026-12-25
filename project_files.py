"""Your project folders, and git asked in a way that only reads. Shared by the checks project_safety and project_undo."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

from process_utils import run_hidden

SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".ipynb_checkpoints"}   # made again by tools
MAX_FOLDERS, GIT_LIMIT = 30, 20


def project_folders(listed) -> tuple:
    """-> ([folders], [notes]). Each folder once. Network folders are left out: they can be slow or away."""
    out, notes = {}, []
    for text in (os.path.expandvars(str(f)) for f in listed):
        if text.replace("/", "\\").startswith("\\\\"):
            notes.append(f"not checked: {text} (a network folder)")
        elif text.strip():
            path = os.path.abspath(text)
            out.setdefault(os.path.normcase(path), Path(path))
    return list(out.values())[:MAX_FOLDERS], notes


def git_program(env=None) -> str:
    """The full path of git. Folders of PATH only: a git.exe that lies in a project folder must not run."""
    name = "git.exe" if os.name == "nt" else "git"
    for place in (os.environ if env is None else env).get("PATH", "").split(os.pathsep):
        if os.path.isabs(place) and os.path.isfile(os.path.join(place, name)):
            return os.path.join(place, name)
    return ""


def ask_git(git: str, repo: Path, *args) -> str | None:
    """git's answer, None when it has none. Only commands that read: no lock, no helper program, no network. The content of a file is asked for by undo only."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    try:
        done = run_hidden([git, "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", str(repo), *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=GIT_LIMIT, env={**env, "GIT_TERMINAL_PROMPT": "0"})
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise OSError(type(exc).__name__) from exc
    return done.stdout if done.returncode == 0 else None


def split(text) -> list:
    return [x for x in (text or "").split("\0") if x]
