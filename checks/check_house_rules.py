"""
Check: house_rules
Did an AI agent do something you told it never to do? Your standing rules as data: house_rules.toml next to the program, and your own in
%USERPROFILE%\\EverydayAI\\house_rules.toml. No AI is asked: a rule is a pattern, so the same work always gives the same answer.

It looks at the text of the last commits in your project folders (the folders of project_safety), and, only when you
switch it on (read_activity_log), at the commands in the AI Activity log that EverydayAI-Handler keeps. A rule that cannot be written as a pattern ("be polite") cannot be checked here.

WARN  - a rule was broken. The card names the commit, or the line in the log. It never shows the text. Press Acknowledge when you have seen it.
PASS  - no rule was broken in what could be looked at; what could not is listed.
ERROR - a file with rules is damaged: a shorter list would look like better work.
SKIP  - there is nothing to look at.

It reads only. What you acknowledged is in history\\house_rules.json.

Settings (config.json -> checks -> house_rules): enabled, severity (MEDIUM), read_activity_log (false), activity_dir (like ai_sanity), max_files (3 days of the log).
"""
from __future__ import annotations

import json
import os
import re
import tomllib
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

from engine import CheckResult
from process_utils import could_not_look
from project_files import ask_git, git_program, project_folders

CHECK_ID = "house_rules"
ROOT = Path(__file__).resolve().parent.parent
OWN, MINE, STATE = ROOT / "house_rules.toml", "%USERPROFILE%\\EverydayAI\\house_rules.toml", ROOT / "history" / "house_rules.json"
DEFAULTS = {"severity": "MEDIUM", "read_activity_log": False, "activity_dir": "%USERPROFILE%\\EverydayAI-Handler\\ai-activity", "max_files": 3}
COMMITS, SHOWN, REMEMBERED = 200, 20, 5000
FIELDS = {"id", "look", "never", "unless", "title", "close", "on"}


class RulesError(Exception):
    """The rules cannot be used; the text is for the owner."""


class HouseRule(NamedTuple):
    id: str
    look: str
    never: re.Pattern
    unless: re.Pattern | None
    title: str
    close: str

    def broken(self, texts) -> bool:
        return any(self.never.search(t) for t in texts) and not (self.unless and any(self.unless.search(t) for t in texts))


def _pattern(text: str) -> re.Pattern:
    from ai_sanity.rules import expand, unknown_macros
    if unknown_macros(text):
        raise ValueError
    return re.compile(expand(text), re.I | re.M)


def _read(path: Path) -> list:
    """[(id, HouseRule or None when it is off)]"""
    try:
        blocks, out = tomllib.loads(path.read_text(encoding="utf-8-sig")).get("rule", []), []
        for b in blocks:
            if set(b) - FIELDS or b["look"] not in ("commits", "commands") or not isinstance(b.get("on", True), bool) or not (b["id"] and b["never"] and b["title"]):
                raise ValueError
            out.append((str(b["id"]), HouseRule(str(b["id"]), b["look"], _pattern(b["never"]), _pattern(b["unless"]) if b.get("unless") else None, str(b["title"]), str(b.get("close", "")))
                        if b.get("on", True) else None))
        return out
    except (OSError, ValueError, KeyError, TypeError, AttributeError, re.error) as exc:
        raise RulesError(f"{path.name} in {path.parent.name} is damaged or holds a wrong rule ({type(exc).__name__})") from None


def rules() -> list:
    found, mine = dict(_read(OWN)), Path(os.path.expandvars(MINE))
    if mine.is_file():
        found.update(_read(mine))
    return [r for r in found.values() if r]


def commits(git: str, folder: Path) -> list:
    """[(project, commit, day, text)] of the last commits of every project in the folder. OSError when git gives no answer."""
    places = [folder] if (folder / ".git").exists() else [p for p in sorted(folder.iterdir()) if (p / ".git").exists()]
    out = []
    for place in places:
        if ask_git(git, place, "rev-parse", "--verify", "-q", "HEAD") is None and ask_git(git, place, "rev-parse", "--git-dir") is not None:
            continue                                                      # a new project without a commit
        said = ask_git(git, place, "log", "HEAD", "--branches", "-n", str(COMMITS), "--format=%H%x1f%ct%x1f%B%x1e")
        if said is None:
            raise OSError("git gave no answer")
        for one in said.split("\x1e"):
            parts = one.strip("\n").split("\x1f", 2)
            if len(parts) == 3:
                out.append((place.name, parts[0], f"{datetime.fromtimestamp(int(parts[1])):%Y-%m-%d}", parts[2]))
    return out


def look(config: dict, every: list) -> tuple:
    """-> ({id: (rule, text for the card)}, [what was looked at], [what could not be])"""
    cfg = {**DEFAULTS, **(config.get("checks", {}).get(CHECK_ID) or {})}
    found, seen, missed = {}, [], []
    on_commits, on_commands = [r for r in every if r.look == "commits"], [r for r in every if r.look == "commands"]
    git = git_program()
    if on_commits and not git:
        missed.append("commits: git is not on this PC")
    elif on_commits:
        safety = config.get("checks", {}).get("project_safety") or {}
        for folder in project_folders([ROOT, *safety.get("folders", [])])[0]:
            try:
                these = commits(git, folder)
            except (OSError, ValueError) as exc:
                missed.append(f"commits in {folder.name} ({type(exc).__name__})")
                continue
            seen += [f"{len(these)} commit(s) in {folder.name}"] if these else []
            for project, sha, day, text in these:
                for r in on_commits:
                    if r.broken([text]):
                        found[f"{r.id}|{sha}"] = (r, f"{r.title}: {project}, commit {sha[:7]} of {day}")
    if on_commands and cfg["read_activity_log"] is not True:
        missed.append("commands: reading the AI Activity log is switched off")
    elif on_commands:
        from ai_sanity.normalize import normalize
        from ai_sanity.sources import DayFileSource
        source = DayFileSource(Path(os.path.expandvars(cfg["activity_dir"])), max_files=max(1, int(cfg["max_files"])))
        rows = source.records()
        if source.problem:
            missed.append(f"commands: {source.problem}")
        if rows:
            seen.append(f"{len(rows)} command(s) in the AI Activity log" + (", the newest ones" if source.capped else ""))
        for row in rows:
            for r in on_commands:
                if r.broken((row.command, normalize(row.command).text)):
                    key = f"{r.id}|{row.command_sha1 or row.record_id}|{row.ts:%Y%m%d%H%M}"        # one command is often logged by more than one source
                    found.setdefault(key, (r, f"{r.title}: {row.file} line {row.line}, {row.ts:%Y-%m-%d %H:%M}"))
    return found, seen, missed


def _known() -> list:
    try:
        return [str(i) for i in json.loads(STATE.read_text(encoding="utf-8"))["seen"]]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def run(config: dict) -> CheckResult:
    severity = (config.get("checks", {}).get(CHECK_ID) or {}).get("severity", DEFAULTS["severity"])
    try:
        every = rules()
    except RulesError as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"The house rules cannot be used: {exc}", remediation="Correct the file, or move it away. Shield changes nothing in it.")
    found, seen, missed = look(config, every)
    known = set(_known())
    new = [(r, text) for i, (r, text) in found.items() if i not in known]
    lines = [f"[~] {text}" for _r, text in new[:SHOWN]] + ([f"... and {len(new) - SHOWN} more"] if len(new) > SHOWN else [])
    notes = [f"looked at: {s}" for s in seen] + [f"not looked at: {m}" for m in missed] + [f"rule: {r.title}" for r in every] + ([f"{len(found) - len(new)} acknowledged"] if len(found) > len(new) else [])
    if new:
        return CheckResult(CHECK_ID, "WARN", severity, f"{len(new)} time(s) a house rule was broken", lines + notes, remediation="\n".join(dict.fromkeys(r.close for r, _t in new if r.close)))
    if not seen:
        return CheckResult(CHECK_ID, "SKIP", severity, "Nothing to look at" if every else "No house rule is on", notes)
    for m in missed:
        if not m.endswith(("not found", "not on this PC", "is switched off")):
            could_not_look(m)
    return CheckResult(CHECK_ID, "PASS", severity, f"No house rule was broken ({len(every)} rules)", notes)


def acknowledge(config: dict) -> list:
    """The Acknowledge button: what is on the card now is not told again."""
    found, known = look(config, rules())[0], _known()
    new = [i for i in found if i not in set(known)]
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_name(STATE.name + ".tmp")
    tmp.write_text(json.dumps({"seen": (known + new)[-REMEMBERED:]}), encoding="utf-8")
    os.replace(tmp, STATE)
    return [found[i][1] for i in new]
