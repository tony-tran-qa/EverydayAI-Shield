"""
Check: project_undo
Shows what changed in your project folders since your starting point, whoever changed it (an AI agent, a program, you), and puts a file back when you
say so. Off until you switch it on, because it keeps copies of your files.

At every scan it looks at the folders of project_safety. When something changed, it keeps the new content in %USERPROFILE%\\EverydayAI\\undo on this PC.
"Look at the changes" shows one file after the other, with the lines before and now: "It is fine", or "Put it back". "Start from now" makes the folders
as they are now the new starting point, for example just before an AI agent starts to work.

Nothing is put back by itself. A file is put back only while it still is what you were shown, and what it held is kept first. A new file is moved to the
undo folder, never deleted. A name that can hold keys or passwords, and a file over 5 MB, is only listed. What git ignores is left out.

PASS  - it looked. The card counts the changes that your git history does not explain: a file that is byte for byte what you pushed, or what your last commit
        holds, is known (undo/explain.py). In a settings file (.json) every changed setting is compared by itself, and the card names those that no commit holds.
        What is known comes last in the window and can be put back as well.
ERROR - a folder could not be looked at or its copies could not be written.
SKIP  - no folder to look at.

Settings (config.json -> checks -> project_undo): enabled, severity (LOW), keep_days (30), keep_mb (300).
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

import review
from engine import CheckResult
from project_files import SKIP, ask_git, git_program, project_folders, split
from undo import compare, explain
from undo.store import Store, UndoError

CHECK_ID = "project_undo"
ROOT = Path(__file__).resolve().parent.parent
DEFAULTS = {"severity": "LOW", "keep_days": 30, "keep_mb": 300}
SHOWN, PAGES, NAMED = 40, 200, 3
REVIEW_ALWAYS = "Look at the changes..."                                      # the button is there on a green card too
ACTION = "Start from now"
ACTION_QUESTION = ("Take your project folders as they are now as the new starting point?\n\nChanges made before this moment are then not shown any more. "
                   "Their earlier content stays in the undo folder as long as the settings say.")
WORDS = {"ask": "- is before, + is now. Did you expect this change?", "accept": "It is fine", "refuse": "Put it back", "reason": "Note (optional):"}


def _cfg(config: dict) -> dict:
    return {**DEFAULTS, **(config.get("checks", {}).get(CHECK_ID) or {})}


def _folders(config: dict) -> tuple:
    other = config.get("checks", {}).get("project_safety") or {}
    listed, notes = project_folders([ROOT, *other.get("folders", [])])
    return [f for f in listed if f.is_dir()], notes + [f"not checked: {f.name} (the folder was not found)" for f in listed if not f.is_dir()], SKIP | {str(s).lower() for s in other.get("skip_folders", [])}


def _ignored_in(git: str):
    def ask(repo: Path) -> list:
        if not git:
            return []
        try:
            said = ask_git(git, repo, "ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z")
        except OSError as exc:
            raise UndoError(f"git gave no answer ({exc}), so it is not known which files to leave out") from exc
        if said is None:
            raise UndoError("git gave no answer, so it is not known which files to leave out")
        return split(said)
    return ask


def _explained(store, folder, found) -> tuple:
    """-> ({path: which commit holds exactly this}, {path: (the commit, [changed settings that it does not hold])})"""
    git = git_program()
    return explain.explain(folder, found, store.get, lambda repo, *args: ask_git(git, repo, *args)) if git and found else ({}, {})


def look(config: dict, store: Store) -> tuple:
    """-> ([(folder, snapshot now, [changes])], [notes], [what went wrong])"""
    folders, notes, skip = _folders(config)
    out, wrong, ignored = [], [], _ignored_in(git_program())
    for folder in folders:
        try:
            now = store.take(folder, skip, ignored)
            out.append((folder, now, compare.changes(store.start(folder), now)))
            notes += [f"not checked: {folder.name}/{u}" for u in now.unread]
        except (OSError, UndoError) as exc:
            wrong.append(f"{folder.name}: " + (str(exc) if isinstance(exc, UndoError) else f"it could not be read ({type(exc).__name__})"))
    return out, notes, wrong


def run(config: dict) -> CheckResult:
    cfg, store = _cfg(config), Store()
    seen, notes, wrong = look(config, store)
    known, same, notes_on = {}, {}, {}
    for folder, _now, found in seen:
        whole, some = _explained(store, folder, found)
        done = {path: commit for path, (commit, left) in some.items() if not left}
        known[folder], same[folder] = whole.keys() | done.keys(), whole
        notes_on.update({(folder, path): ", " + _left(left) for path, (_commit, left) in some.items() if left})
        notes += [f"{folder.name}: in {path} every changed setting is {commit}" for path, commit in done.items()]
    total = sum(len(found) for _f, _n, found in seen)
    lines = [f"{folder.name}: {c.path} is {compare.WORDS[c.kind]}" + (f" (moved: {c.moved})" if c.moved else "") + notes_on.get((folder, c.path), "") for folder, _now, found in seen for c in found if c.path not in known[folder]]
    for folder, by in same.items():
        for one in dict.fromkeys(by.values()):
            notes.append(f"{folder.name}: {sum(v == one for v in by.values())} changed file(s) are exactly {one}")
    try:
        gone = store.tidy(int(cfg["keep_days"]), int(cfg["keep_mb"]))
        notes += [f"{gone} old snapshot(s) removed"] if gone else []
        notes.append(f"{store.size() / 1024 ** 2:.0f} MB in {store.root}")
    except (OSError, ValueError, TypeError) as exc:
        wrong.append(f"The undo folder was not tidied ({type(exc).__name__})")
    for folder, now, _found in seen:
        no = [k.why for k in now.files.values() if not k.sha]
        starts = store.start(folder)
        notes.append(f"{folder.name}: {len(now.files)} files, starting point {starts.when:%Y-%m-%d %H:%M}" + (f", {len(no)} only listed (keys and passwords, over 5 MB, or in use)" if no else ""))
    shown = lines[:SHOWN] + ([f"... and {len(lines) - SHOWN} more"] if len(lines) > SHOWN else [])
    if wrong:
        return CheckResult(CHECK_ID, "ERROR", cfg["severity"], f"{len(wrong)} thing(s) could not be done, so an undo may be missing", wrong + shown + notes,
                           remediation="Look at the lines above. A folder that is too big: list its subfolders in project_safety instead.")
    if not seen:
        return CheckResult(CHECK_ID, "SKIP", cfg["severity"], "No project folder to look at", notes)
    return CheckResult(CHECK_ID, "PASS", cfg["severity"], _message(total, len(lines)), shown + notes)


def _left(names) -> str:
    return f"{len(names)} setting(s) that no commit holds: " + ", ".join(names[:NAMED]) + (f" and {len(names) - NAMED} more" if len(names) > NAMED else "")


def _message(total: int, open_: int) -> str:
    if not total:
        return "Nothing changed since your starting point"
    if not open_:
        return f"Every change is in your git history ({total} file(s) since your starting point)"
    return f"{open_} changed file(s) that no commit explains" + (f"; {total - open_} more are in your git history" if total > open_ else "")


# ---- the buttons on the card

def action(config: dict) -> tuple:
    store = Store()
    seen, _notes, wrong = look(config, store)
    try:
        for folder, now, _found in seen:
            store.set_start(folder, now)
    except UndoError as exc:
        return False, [str(exc)]
    return not wrong, wrong + [f"The starting point is now {datetime.now():%H:%M} for {len(seen)} folder(s)."]


_shown: dict = {}                                                          # what the window showed: exactly that is accepted or put back


def _known(path, whole, some) -> str:
    if path in whole:
        return f"Yes, exactly {whole[path]}"
    if path not in some:
        return "No commit holds this"
    commit, left = some[path]
    return _left(left) if left else f"Yes, every changed setting is {commit}"


def _item(store, folder, history, c, known) -> review.Item:
    before, after = compare.seen_between(history, c)
    when = (f"between {before:%Y-%m-%d %H:%M} and {after:%H:%M}" if before and before.date() == after.date() else f"between {before:%Y-%m-%d %H:%M} and {after:%Y-%m-%d %H:%M}") if before and after else "not known"
    facts = (("Folder", str(folder)), ("File", c.path), ("Changed", when), ("Known", known))
    does = {"changed": "The file gets the content it had at your starting point. What it holds now is kept.", "gone": "The file is made again as it was at your starting point.",
            "new": "The file is moved to the undo folder. It is not deleted."}[c.kind]
    no = compare.why_not(c)
    return review.Item(f"{folder}|{c.path}", f"{c.path} is {compare.WORDS[c.kind]}", facts + ((("Look out", no),) if no else ()), compare.difference(store, c),
                       "This file is not shown again until it changes again.", refuse="" if no else does)


def review_items(config: dict) -> list:
    store = Store()
    if not any(store.names(f) for f in _folders(config)[0]):
        raise review.ReviewError("There is nothing to compare with yet. Press Scan Now first.")
    seen, _notes, wrong = look(config, store)
    _shown.clear()
    items, rows, histories = [], [], {}
    for folder, _now, found in seen:
        (whole, some), histories[folder] = _explained(store, folder, found), compare.History(store, folder)
        rows += [(folder, c, _known(c.path, whole, some)) for c in found]
    for folder, c, known in sorted(rows, key=lambda r: r[2].startswith("Yes"))[:PAGES]:       # what nobody wrote down comes first
        item = _item(store, folder, histories[folder], c, known)
        _shown[item.key] = (folder, c)
        items.append(item)
    if wrong and not items:
        raise review.ReviewError(wrong[0])
    return items


def _of(item) -> tuple:
    if item.key not in _shown:
        raise review.ReviewError("This was not shown. Close this window and open it again.")
    return _shown[item.key]


def review_accept(config: dict, item, reason: str) -> bool:
    folder, c = _of(item)
    try:
        Store().accept(folder, c.path, c.new)
        return True
    except UndoError as exc:
        raise review.ReviewError(str(exc)) from None


def review_refuse(config: dict, item, reason: str) -> bool:
    folder, c = _of(item)
    if compare.why_not(c):
        raise review.ReviewError(compare.why_not(c))
    try:
        return Store().put_back(folder, c.path, c.old.sha if c.old else "", c.new.sha if c.new else "") != "it is gone already"
    except UndoError as exc:
        raise review.ReviewError(str(exc)) from None
