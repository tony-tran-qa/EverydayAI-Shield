"""
Check: project_undo
Shows what changed in your project folders since your starting point, whoever changed it (an AI agent, a program, you), and puts a file back when you
say so. Off until you switch it on, because it keeps copies of your files.

At every scan it looks at the folders of project_safety. When something changed, it keeps the new content in %USERPROFILE%\\EverydayAI\\undo on this PC.
"Look at the changes" shows one file after the other, with the lines before and now: "It is fine", or "Put it back". "Start from now" makes the folders
as they are now the new starting point, for example just before an AI agent starts to work.

Nothing is put back by itself. A file is put back only while it still is what you were shown, and what it held is kept first. A new file is moved to the
undo folder, never deleted. A name that can hold keys or passwords, and a file over 5 MB, is only listed. What git ignores is left out.

PASS  - it looked; the card says how many files are different from the starting point.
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
from undo import compare
from undo.store import Store, UndoError

CHECK_ID = "project_undo"
ROOT = Path(__file__).resolve().parent.parent
DEFAULTS = {"severity": "LOW", "keep_days": 30, "keep_mb": 300}
SHOWN, PAGES = 40, 200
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
    lines = [f"{folder.name}: {c.path} is {compare.WORDS[c.kind]}" + (f" (moved: {c.moved})" if c.moved else "") for folder, _now, found in seen for c in found]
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
    return CheckResult(CHECK_ID, "PASS", cfg["severity"], f"{len(lines)} file(s) are different from your starting point" if lines else "Nothing changed since your starting point", shown + notes)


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


def _item(store, folder, history, c) -> review.Item:
    before, after = compare.seen_between(history, c)
    when = (f"between {before:%Y-%m-%d %H:%M} and {after:%H:%M}" if before and before.date() == after.date() else f"between {before:%Y-%m-%d %H:%M} and {after:%Y-%m-%d %H:%M}") if before and after else "not known"
    facts = (("Folder", str(folder)), ("File", c.path), ("Changed", when))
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
    items = []
    for folder, _now, found in seen:
        history = compare.History(store, folder)
        for c in found[:PAGES - len(items)]:
            item = _item(store, folder, history, c)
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
