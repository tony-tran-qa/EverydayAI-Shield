"""Real git projects for the tests. Starting git takes most of the time of such a test, so a project is made once in a run, and each test gets a copy of the folder."""
import functools
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from project_files import git_program

GIT = git_program()
needs_git = pytest.mark.skipif(not GIT, reason="git is not here")
WHEN = 1_800_000_000
_SETTINGS = ("core.autocrlf=false", "init.defaultBranch=main", "commit.gpgsign=false", "gc.auto=0", "maintenance.auto=false", "init.templateDir=")


def git(folder, *args, when=WHEN) -> str:
    """Runs git in the folder as somebody invented, with none of this PC's own settings. -> what it said."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {f"GIT_{who}_{what}": value for who in ("AUTHOR", "COMMITTER") for what, value in (("NAME", "t"), ("EMAIL", "t@example.com"), ("DATE", f"{int(when)} +0000"))}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    done = subprocess.run([GIT, *(x for s in _SETTINGS for x in ("-c", s)), "-C", str(folder), *args], env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert done.returncode == 0, f"git {args[0]}: {done.stderr}"
    return done.stdout.strip()


def commit(folder, text="more", push=False, everything=True, when=WHEN) -> str:
    """-> the first seven characters of the new commit."""
    if everything:
        git(folder, "add", "-A")
    said = git(folder, "-c", "core.abbrev=7", "commit", "-m", text, when=when)
    if push:
        git(folder, "push", "-q", "origin", "HEAD:main")
    return re.match(r"\[.*?([0-9a-f]{7,})\]", said)[1][:7]


@functools.lru_cache(maxsize=None)
def _made(build) -> Path:
    folder = Path(tempfile.mkdtemp(prefix="project_"))
    build(folder)
    return folder


def copy_of(build, to):
    """`build(folder)` makes something with git, once in a run; `to` gets a copy of what is in it. Times of files are kept. A remote in it must have a relative address."""
    shutil.copytree(_made(build), to, dirs_exist_ok=True)
    return Path(to)
