"""Where this copy of the program came from: the git commit of the folder it runs from, for the About box and for bug reports.

It reads the .git folder directly (HEAD, the branch file, packed-refs) and never starts git, so it costs a few small file reads and works on
a PC without git. A packaged build has no .git folder: the packaging step writes build_info.json next to the program, {"commit": "<40 hex>",
"branch": "main"}, and that is read instead. When neither exists the answer is "not available" and nothing fails.

It reports the last COMMIT in the folder. Edits that are not committed yet are not shown (that would need `git status`).
Stdlib only; no side effects on import; never raises.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

HASH = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
REF = re.compile(r"^refs/[A-Za-z0-9._/-]+$")
SHORT = 7
FALLBACK_FILE = "build_info.json"
NOT_AVAILABLE = "not available (no .git folder next to the program and no build_info.json)"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace").strip()


def _git_dir(base: Path):
    """The .git folder; a worktree or submodule has a .git FILE that says 'gitdir: <path>'."""
    git = base / ".git"
    if git.is_dir():
        return git
    if git.is_file():
        text = _read(git)
        if text.startswith("gitdir:"):
            target = Path(text[len("gitdir:"):].strip())
            return target if target.is_absolute() else (base / target).resolve()
    return None


def _ref_hash(git_dir: Path, ref: str) -> str:
    """The commit a ref points to: its own file first, then packed-refs; a worktree's shared refs live in the folder named by `commondir`."""
    dirs = [git_dir]
    common = git_dir / "commondir"
    if common.is_file():
        dirs.append((git_dir / _read(common)).resolve())
    for folder in dirs:
        loose = folder / ref
        if loose.is_file() and HASH.match(_read(loose)):
            return _read(loose)
        packed = folder / "packed-refs"
        if packed.is_file():
            for line in _read(packed).splitlines():      # "# comment" and "^<hash>" (peeled tag) lines fail the hash test below
                commit, _, name = line.partition(" ")
                if name == ref and HASH.match(commit):
                    return commit
    return ""


def from_git(base: Path):
    git_dir = _git_dir(base)
    if git_dir is None or not (git_dir / "HEAD").is_file():
        return None
    head = _read(git_dir / "HEAD")
    if head.startswith("ref:"):
        ref = head[4:].strip()
        if not REF.match(ref) or ".." in ref:
            return None
        commit = _ref_hash(git_dir, ref)
        return {"commit": commit, "branch": ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref} if commit else None
    return {"commit": head, "branch": ""} if HASH.match(head) else None        # detached HEAD


def from_file(base: Path):
    data = json.loads(_read(base / FALLBACK_FILE))
    commit, branch = data.get("commit"), data.get("branch", "")
    if not isinstance(commit, str) or not HASH.match(commit) or not isinstance(branch, str):
        return None
    return {"commit": commit, "branch": branch[:80]}


def source_version(base=None) -> dict:
    """-> {"commit": full hash or "", "short": first 7, "branch": name or "", "origin": "git" | "build_info.json" | ""}."""
    base = Path(base) if base is not None else Path(__file__).resolve().parent
    for origin, reader in (("git", from_git), ("build_info.json", from_file)):
        try:
            found = reader(base)
        except Exception:
            found = None
        if found:
            return {**found, "short": found["commit"][:SHORT], "origin": origin}
    return {"commit": "", "short": "", "branch": "", "origin": ""}


def describe(info: dict) -> str:
    """'2f72e20 (main)', '2f72e20 (detached HEAD)', or the not-available text."""
    if not info.get("commit"):
        return NOT_AVAILABLE
    return f"{info['short']} ({info['branch'] or 'detached HEAD'})"
