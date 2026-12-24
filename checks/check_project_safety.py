"""
Check: project_safety
Is the work in your project folders safe if a program or an AI agent deletes it?

WARN - many files vanished from a folder within an hour (at least vanished_files AND vanished_percent of it); the folder or its git history is
       gone; changed or new files have not been committed for work_days days; commits have not been pushed for work_days days. It stays WARN
       until the files are back, the work is committed or pushed, or you press Acknowledge.
PASS - nothing of this. The card says for each folder what git knows about it.
ERROR - none of the folders could be read.
SKIP - no folder to look at.

Counts files by name and size and asks git for its state. It never opens a file of yours, and it never deletes, restores, commits or pushes.
A file that was moved inside the folder has not vanished. A file that a new commit or another branch took away has not either.
The first run only records. File names, sizes and what you acknowledged are in history\\project_safety.json (local, never committed).

Settings (config.json -> checks -> project_safety): enabled, severity (HIGH), folders (more project folders; Shield's own folder is always looked
at), skip_folders (more folder names to leave out), vanished_files (20), vanished_percent (10), work_days (3), state_file.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

from engine import CheckResult
from process_utils import run_hidden

CHECK_ID = "project_safety"
ROOT = Path(__file__).resolve().parent.parent
DEFAULTS = {"severity": "HIGH", "folders": [], "skip_folders": [], "vanished_files": 20, "vanished_percent": 10, "work_days": 3,
            "state_file": "history\\project_safety.json"}
SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".ipynb_checkpoints"}   # made again by tools
MAX_FILES, MAX_FOLDERS, MAX_REPOS = 20000, 30, 10
WINDOW, DAY, GIT_LIMIT = 3600, 86400, 20
_HASH = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
REMEDIATION = ("Vanished files: stop the program or AI agent that is working there. Look at \"git status\" in the folder; \"git restore <file>\" brings back what "
               "was committed. For the rest look in the Recycle Bin and in your backup before you save new files. Work that is only on this PC: commit it and "
               "push it. If it is meant to be so, press Acknowledge.")


# ---- the files

def listing(folder: Path, skip) -> tuple:
    """-> ({relative path: size}, [relative folders that could not be read], complete)"""
    found, unread, todo = {}, [], [""]
    while todo:
        rel = todo.pop()
        try:
            with os.scandir(folder / rel) as entries:
                for e in sorted(entries, key=lambda x: x.name):
                    name = f"{rel}/{e.name}" if rel else e.name
                    if e.is_dir(follow_symlinks=False):
                        if e.name.lower() not in skip and not getattr(os.path, "isjunction", lambda _p: False)(e.path):
                            todo.append(name)
                    elif e.is_file(follow_symlinks=False):
                        if len(found) >= MAX_FILES:
                            return found, unread, False
                        found[name] = e.stat(follow_symlinks=False).st_size
        except OSError:
            if not rel:
                raise
            unread.append(rel)
    return found, unread, True


def vanished(before: dict, now: dict, unread) -> dict:
    """What was there and is not any more. A file with the same name and size that appeared elsewhere was moved."""
    arrived = Counter((p.rsplit("/", 1)[-1], s) for p, s in now.items() if p not in before)
    out = {}
    for path, size in before.items():
        if path in now or any(path.startswith(u + "/") for u in unread):
            continue
        key = (path.rsplit("/", 1)[-1], size)
        if arrived[key]:
            arrived[key] -= 1
        else:
            out[path] = size
    return out


# ---- git

def git_program(env=None) -> str:
    """The full path of git. Folders of PATH only: a git.exe that lies in a project folder must not run."""
    name = "git.exe" if os.name == "nt" else "git"
    for place in (os.environ if env is None else env).get("PATH", "").split(os.pathsep):
        if os.path.isabs(place) and os.path.isfile(os.path.join(place, name)):
            return os.path.join(place, name)
    return ""


def ask_git(git: str, repo: Path, *args) -> str | None:
    """git's answer, None when it has none. Only commands that read: no file content, no lock, no helper program, no network."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    try:
        done = run_hidden([git, "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", str(repo), *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=GIT_LIMIT, env={**env, "GIT_TERMINAL_PROMPT": "0"})
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise OSError(type(exc).__name__) from exc
    return done.stdout if done.returncode == 0 else None


def split(text) -> list:
    return [x for x in (text or "").split("\0") if x]


def repos_in(folder: Path, files) -> list:
    """The folder itself, or the folders directly in it, that have a .git. As relative names; '' is the folder itself."""
    if (folder / ".git").exists():
        return [""]
    return [n for n in sorted({p.split("/", 1)[0] for p in files if "/" in p}) if (folder / n / ".git").exists()]


def look_repo(git: str, repo: Path) -> dict:
    """What git knows, without comparing any content."""
    head = (ask_git(git, repo, "rev-parse", "--verify", "HEAD") or "").strip()
    changed, new = ask_git(git, repo, "diff-files", "--ignore-submodules=all", "--name-only", "-z"), ask_git(git, repo, "ls-files", "--others", "--exclude-standard", "-z")
    remotes = ask_git(git, repo, "remote")
    if changed is None or new is None or remotes is None:
        raise OSError("git gave no answer")
    staged = ask_git(git, repo, "diff-index", "--cached", "--ignore-submodules=all", "--name-only", "-z", "HEAD") if _HASH.fullmatch(head) else ""
    commits = []
    if remotes.strip() and head:
        for line in (ask_git(git, repo, "log", "HEAD", "--branches", "--not", "--remotes", "--format=%H %ct", "-n", "500") or "").splitlines():
            sha, _, when = line.partition(" ")
            if when.isdigit():
                commits.append((sha, int(when)))
    return {"head": head, "open": sorted({*split(changed), *split(new), *split(staged)}), "commits": commits, "remote": bool(remotes.strip())}


def tree(git: str, repo: Path, commit: str) -> set:
    return set(split(ask_git(git, repo, "ls-tree", "-r", "--name-only", "-z", commit))) if _HASH.fullmatch(commit or "") else set()


# ---- what is remembered

def _state_path(cfg: dict) -> Path:
    path = Path(str(cfg["state_file"]).replace("\\", os.sep))
    return path if path.is_absolute() else ROOT / path


def load_state(path: Path) -> dict:
    """A damaged file is kept aside and counts as a first run."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        folders = {str(k): {"files": dict(v["files"]), "recent": {p: (int(s), float(t)) for p, (s, t) in v["recent"].items()}, "lost": dict(v["lost"]),
                            "heads": dict(v["heads"])} for k, v in data["folders"].items()}
        return {"folders": folders, "acknowledged": [str(i) for i in data["acknowledged"]]}
    except FileNotFoundError:
        return {"folders": {}, "acknowledged": []}
    except (ValueError, KeyError, TypeError, AttributeError):
        os.replace(path, path.with_name(f"{path.name}.bad-{datetime.now():%Y%m%d-%H%M%S}"))
        return {"folders": {}, "acknowledged": []}


def save_state(path: Path, state: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    os.replace(tmp, path)


# ---- one folder

def names(paths, limit=3) -> str:
    paths = sorted(paths)
    return ", ".join(paths[:limit]) + (f" and {len(paths) - limit} more" if len(paths) > limit else "")


def _days(seconds) -> int:
    return int(seconds // DAY)


def look_folder(folder: Path, known: dict | None, cfg: dict, git: str, now: float) -> tuple:
    """-> (what to remember, {id: problem}, [notes])"""
    key, label, problems, notes = str(folder), f"project {folder.name}", {}, []
    skip = SKIP | {str(s).lower() for s in cfg["skip_folders"]}
    if not folder.is_dir():
        if known is None:
            return None, {}, [f"not checked: {label} (the folder was not found)"]
        return known, {f"gone|{key}": f"{label}: the whole folder is gone, or its drive is not connected ({len(known['files'])} files before)"}, []
    files, unread, complete = listing(folder, skip)
    first = known is None
    known = known or {"files": {}, "recent": {}, "lost": {}, "heads": {}}
    repos, looks = repos_in(folder, files), {}
    for repo in repos[:MAX_REPOS] if git else []:
        try:
            looks[repo] = look_repo(git, folder / repo)
        except OSError as exc:
            notes.append(f"not checked: the git state of {label}{'/' + repo if repo else ''} ({exc})")
    heads = {**known["heads"], **{r: one["head"] for r, one in looks.items()}}

    # files
    if complete:
        gone = vanished(known["files"], files, unread)
        for repo, one in looks.items():
            old = known["heads"].get(repo)
            if gone and old and old != one["head"]:                  # another commit or branch: git took these away, and still has them
                pre = repo + "/" if repo else ""
                by_git = {pre + p for p in tree(git, folder / repo, old) - tree(git, folder / repo, one["head"])}
                gone = {p: s for p, s in gone.items() if p not in by_git}
        recent = {p: v for p, v in known["recent"].items() if now - v[1] < WINDOW and p not in files} | {p: (s, now) for p, s in gone.items()}
        lost = {p: s for p, s in known["lost"].items() if p not in files}
        before = len(files) + len(recent)
        if len(recent) >= max(1, cfg["vanished_files"]) and len(recent) * 100 >= cfg["vanished_percent"] * before:
            lost |= {p: s for p, (s, _t) in recent.items()}
            recent = {}
        kept = {p: s for p, s in known["files"].items() if any(p.startswith(u + "/") for u in unread)}
        remember = {"files": {**files, **kept}, "recent": recent, "lost": lost, "heads": heads}
    else:
        remember = {**known, "heads": heads}
        notes.append(f"{label}: more than {MAX_FILES} files, so vanished files are not counted there. List its subfolders instead")
    if remember["lost"]:
        lost, safe = remember["lost"], 0
        for repo, one in looks.items():
            pre = repo + "/" if repo else ""
            safe += len({pre + p for p in tree(git, folder / repo, one["head"])} & set(lost))
        where = Counter(p.rsplit("/", 1)[0] if "/" in p else "the folder itself" for p in lost).most_common(1)[0][0]
        problems[f"lost|{key}"] = (f"{label}: {len(lost)} files vanished within an hour, most of them from {where}: {names(lost)}. git can bring back {safe}; "
                                   f"{len(lost) - safe} are not in the last commit")

    # git
    for repo in sorted(set(known["heads"]) - set(repos)):
        if repo and not (folder / repo).is_dir():
            heads.pop(repo, None)                                    # the whole project went; its files are counted above
            continue
        problems[f"history|{key}|{repo}"] = f"{label}{'/' + repo if repo else ''}: the git history (.git folder) is gone"
    for repo, one in looks.items():
        shown = label + ("/" + repo if repo else "")
        old, ages = [], []
        for path in one["open"]:
            try:
                age = now - os.stat(folder / repo / path).st_mtime
            except OSError:
                continue                                             # deleted: counted above
            if age >= cfg["work_days"] * DAY:
                old.append(path)
                ages.append(age)
        for path, age in zip(old, ages):
            problems[f"file|{key}|{repo}|{path}"] = (shown, path, age)
        for sha, when in one["commits"]:
            if now - when >= cfg["work_days"] * DAY:
                problems[f"commit|{key}|{repo}|{sha}"] = (shown, sha[:7], now - when)
        text = f"{len(one['open'])} file(s) not committed" if one["open"] else "everything is committed"
        text += f", {len(one['commits'])} commit(s) not pushed" if one["commits"] else ", everything is pushed" if one["remote"] else ", git knows no copy outside this PC"
        notes.append(f"{shown}: {text}")
    if len(repos) > MAX_REPOS:
        notes.append(f"{label}: git was asked about the first {MAX_REPOS} of {len(repos)} projects in it")
    if not repos:
        notes.append(f"{label}: not in git, so vanished files can only come from the Recycle Bin or a backup")
    elif not git:
        notes.append(f"{label}: git is not on this PC, so its state is not checked")
    notes += [f"not checked: {label}/{u}" for u in unread]
    notes.append(f"{label}: {len(files)} files" + (", recorded for the first time" if first else ""))
    return remember, problems, notes


# ---- the check

def _cfg(config: dict) -> dict:
    return {**DEFAULTS, **config.get("checks", {}).get(CHECK_ID, {})}


def folders(cfg: dict) -> tuple:
    """-> ([folders], [notes]). Network folders are left out: they can be slow or away."""
    out, notes = {}, []
    for text in [str(ROOT), *(os.path.expandvars(str(f)) for f in cfg["folders"])]:
        if text.replace("/", "\\").startswith("\\\\"):
            notes.append(f"not checked: {text} (a network folder)")
        elif text.strip():
            path = os.path.abspath(text)
            out.setdefault(os.path.normcase(path), Path(path))
    return list(out.values())[:MAX_FOLDERS], notes


def look(cfg: dict, now: float | None = None) -> dict:
    now, place = time.time() if now is None else now, _state_path(cfg)
    state, git = load_state(place), git_program()
    problems, remember, (listed, notes), failed = {}, {}, folders(cfg), 0
    for folder in listed:
        try:
            keep, found, said = look_folder(folder, state["folders"].get(str(folder)), cfg, git, now)
        except OSError as exc:
            failed += 1
            keep, found, said = state["folders"].get(str(folder)), {}, [f"not checked: project {folder.name} ({type(exc).__name__})"]
        if keep is not None:
            remember[str(folder)] = keep
        problems.update(found)
        notes += said
    known = [i for i in state["acknowledged"] if i in problems or failed]
    after = {"folders": remember, "acknowledged": known}
    if json.dumps(after) != json.dumps(state):
        save_state(place, after)
    return {"problems": problems, "notes": notes, "state": after, "place": place, "folders": listed, "failed": failed}


def texts(problems: dict) -> list:
    """One line per problem; files and commits of one project are put together."""
    out, groups = [], {}
    for i, what in problems.items():
        if isinstance(what, str):
            out.append(what)
        else:
            groups.setdefault((i.split("|", 1)[0], what[0]), []).append(what[1:])
    for (kind, shown), items in groups.items():
        oldest = _days(max(age for _n, age in items))
        what = f"{len(items)} changed or new file(s) are not committed" if kind == "file" else f"{len(items)} commit(s) are not pushed"
        out.append(f"{shown}: {what}, the oldest for {oldest} days: {names(n for n, _a in items)}")
    return out


def acknowledge(config: dict) -> list:
    """Called by the Acknowledge button. Vanished files are then accepted as gone; the rest is quiet until something new is added."""
    seen = look(_cfg(config))
    state, known = seen["state"], set(seen["state"]["acknowledged"])
    cleared = texts({i: t for i, t in seen["problems"].items() if i not in known})
    for one in state["folders"].values():
        one["lost"] = {}
    for i in seen["problems"]:
        if i.startswith("history|"):
            _kind, folder, repo = i.split("|", 2)
            state["folders"][folder]["heads"].pop(repo, None)
    state["acknowledged"] = [i for i in seen["problems"] if not i.startswith(("lost|", "history|"))]
    save_state(seen["place"], state)
    return cleared


def run(config: dict) -> CheckResult:
    cfg = _cfg(config)
    severity = cfg["severity"]
    try:
        seen = look(cfg)
    except OSError as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"The project folders could not be checked ({type(exc).__name__})")
    known = set(seen["state"]["acknowledged"])
    new = texts({i: t for i, t in seen["problems"].items() if i not in known})
    notes = [f"acknowledged: {t}" for t in texts({i: t for i, t in seen["problems"].items() if i in known})] + seen["notes"]
    count = len(seen["folders"])
    if new:
        return CheckResult(CHECK_ID, "WARN", severity, f"{len(new)} thing(s) to look at in your project folders", [f"[~] {t}" for t in new] + notes, remediation=REMEDIATION)
    if not count:
        return CheckResult(CHECK_ID, "SKIP", severity, "No project folder to look at", notes)
    if seen["failed"] == count:
        return CheckResult(CHECK_ID, "ERROR", severity, "None of the project folders could be read", notes)
    return CheckResult(CHECK_ID, "PASS", severity, f"{count} project folder(s): no files vanished, no work waiting to be saved", notes)
