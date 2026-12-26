"""
Check: ai_tool_settings
Keeps copies of the settings files of your AI tools, and says when a server, a hook or a permission that was in one of them is gone or was changed. That happens: an update or a repair of an AI
tool can write its settings file new.

At every scan it looks at the files in mcp_paths and at the settings of Claude Code, and keeps a copy when one of them is other than before (%USERPROFILE%\\EverydayAI\\settings, on this PC only).
Only the entries that start programs or allow something are compared: the servers (mcpServers), hooks and permissions. An AI tool writes other things in the same file all the time; they are kept
in the copy and not reported. A new entry is taken over as it is: whether a new server is all right is the question of mcp_baseline_drift and mcp_tool_changes.

"Check and accept" shows what is gone or changed. "It is fine": that is how it should be from now on. "Put it back": only these entries go back into the file, everything else in it stays, and
what the file holds now is kept first. Nothing is put back by itself.

PASS  - every entry that was there is still there, as it was.
WARN  - an entry is gone or changed, or the file cannot be read any more.
SKIP  - there is none of these files.
ERROR - a file could not be looked at, or the copies could not be written.

Settings (config.json -> checks -> ai_tool_settings): enabled, severity (MEDIUM), keep_days (90), keep_mb (20). The files: mcp_paths.
"""
import review
import tool_settings
from engine import CheckResult
from undo.store import UndoError

CHECK_ID = "ai_tool_settings"
DEFAULTS = {"severity": "MEDIUM", "keep_days": 90, "keep_mb": 20}
WORDS = {"ask": "- is gone or was so before, + is so now. Did you expect this?", "accept": "It is fine", "refuse": "Put it back", "reason": "Note (optional):"}
_shown: dict = {}                                    # {key: (file, what it held, what it holds now, the snapshot, the entries)}: exactly that is accepted or put back


def _cfg(config: dict) -> dict:
    return {**DEFAULTS, **(config.get("checks", {}).get(CHECK_ID) or {})}


def _look(config: dict) -> tuple:
    """-> ([(file, before, now, snapshot, gone, changed)], [notes], [what went wrong])"""
    keep, seen, notes, wrong = tool_settings.store(), [], [], []
    for file in tool_settings.files(config):
        try:
            before, now, snap = tool_settings.look(file, keep)
            gone, changed, new = tool_settings.compare(before, now)
            if file.name not in snap.files and not before:
                continue
            if new and not gone and not changed:
                keep.accept(file.parent, file.name, snap.files[file.name])
                notes.append(f"{file.parent.name}/{file.name}: new, and kept from now on: {', '.join(name for _part, name in new)}")
            seen.append((file, before, now, snap, gone, changed))
        except (OSError, UndoError) as exc:
            wrong.append(f"{file.parent.name}/{file.name}: " + (str(exc) if isinstance(exc, UndoError) else f"it could not be read ({type(exc).__name__})"))
    return seen, notes, wrong


def _broken(now, before) -> bool:
    return now is None and before is not None


def run(config: dict) -> CheckResult:
    cfg, keep = _cfg(config), tool_settings.store()
    seen, notes, wrong = _look(config)
    lines = []
    for file, before, now, _snap, gone, changed in seen:
        where = f"{file.parent.name}/{file.name}"
        if _broken(now, before):
            lines.append(f"[!] {where} cannot be read any more. There is a copy from before")
            continue
        lines += [f"[!] {where}: {name} is gone from {part}" for part, name in gone] + [f"[~] {where}: {name} in {part} was changed" for part, name in changed]
        notes.append(f"{where}: {len(tool_settings.entries(now))} server(s), hook(s) and permission(s), copies: {len(keep.names(file.parent))}")
    try:
        keep.tidy(int(cfg["keep_days"]), int(cfg["keep_mb"]))
        notes.append(f"{keep.size() / 1024:.0f} KB in {keep.root}")
    except (OSError, ValueError, TypeError) as exc:
        wrong.append(f"The copies were not tidied ({type(exc).__name__})")
    if wrong:
        return CheckResult(CHECK_ID, "ERROR", cfg["severity"], f"{len(wrong)} thing(s) could not be done, so a copy may be missing", wrong + lines + notes)
    if not seen:
        return CheckResult(CHECK_ID, "SKIP", cfg["severity"], "There is no settings file of an AI tool to look at", notes)
    if lines:
        return CheckResult(CHECK_ID, "WARN", cfg["severity"], f"{len(lines)} setting(s) of an AI tool are gone or changed", lines + notes,
                           remediation="Check and accept shows them. Put it back brings back only these entries. Quit the AI tool first and start it again after it.")
    return CheckResult(CHECK_ID, "PASS", cfg["severity"], f"The settings of your AI tools are as they were ({len(seen)} file(s), with copies)", notes)


def review_items(config: dict) -> list:
    seen, _notes, wrong = _look(config)
    _shown.clear()
    items = []
    for file, before, now, snap, gone, changed in seen:
        broken = _broken(now, before)
        if not (gone or changed or broken):
            continue
        old, new = tool_settings.entries(before), tool_settings.entries(now)
        text = "\n".join([f"- {tool_settings.shown(k, old[k])}" for k in gone] + [x for k in changed for x in (f"- {tool_settings.shown(k, old[k])}", f"+ {tool_settings.shown(k, new[k])}")])
        does = ("The whole file gets its earlier content." if broken else "Only these entries are put back. Everything else in the file stays.") + " What it holds now is kept first. Quit the AI tool before, and start it again after it."
        item = review.Item(f"settings|{file}", f"{file.name}: " + ("it cannot be read any more" if broken else f"{len(gone)} gone, {len(changed)} changed"), (("File", str(file)),), text or "It held no servers, hooks or permissions.",
                           "That is how it should be from now on.", refuse=does)
        _shown[item.key] = (file, before, now, snap, gone + changed)
        items.append(item)
    if wrong and not items:
        raise review.ReviewError(wrong[0])
    return items


def _of(item) -> tuple:
    if item.key not in _shown:
        raise review.ReviewError("This was not shown. Close this window and open it again.")
    return _shown[item.key]


def review_accept(config: dict, item, reason: str) -> bool:
    file, _before, _now, snap, _keys = _of(item)
    try:
        tool_settings.store().accept(file.parent, file.name, snap.files.get(file.name))
        return True
    except UndoError as exc:
        raise review.ReviewError(str(exc)) from None


def review_refuse(config: dict, item, reason: str) -> bool:
    file, before, now, snap, keys = _of(item)
    try:
        tool_settings.write(file, tool_settings.merged(before, now, keys), tool_settings.store(), snap)
        return True
    except UndoError as exc:
        raise review.ReviewError(str(exc)) from None
