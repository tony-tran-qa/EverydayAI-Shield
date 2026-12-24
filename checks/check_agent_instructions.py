"""
Check: agent_instructions
AI agents do what their instruction files say: CLAUDE.md, AGENTS.md, Cursor and Copilot rules, skills, commands, subagents. This check looks at
these files in your user folder and in the projects Claude Code knows.

FAIL - a file holds text you cannot see: Unicode tag characters, characters that turn the reading direction, or long runs of zero-width
       characters. No editor shows them, an AI agent reads them.
WARN - a line asks the agent to do something an instruction file has no reason to ask: ignore earlier instructions, keep something from you, run a
       script straight from the web, send keys away, skip the permission questions; a single zero-width character; or a file that counts for all your
       projects is new, changed or gone. It stays WARN until the text is gone or you press Acknowledge.
PASS - nothing found. Files that changed in one project are listed as notes (warn_on_project_changes makes them a WARN).
SKIP - there are no such files.

Read-only. The text never leaves the check: a finding names the file, the line number and the rule, never the line. What is remembered (hash and size of
each file, what you acknowledged) is in history\\agent_instructions.json (local, never committed). The first run only records.

Settings (config.json -> checks -> agent_instructions): enabled, severity (HIGH), folders (more project folders), ignore_files (names or endings to leave
out, for example "docs\\\\AGENTS.md"), warn_on_project_changes (false), projects_file, state_file.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from datetime import datetime
from pathlib import Path

from agent_text import ODD, UNSEEN, findings_in, unseen      # noqa: F401  (unseen: used by the tests)
from engine import CheckResult

CHECK_ID = "agent_instructions"
ROOT = Path(__file__).resolve().parent.parent
DEFAULTS = {"severity": "HIGH", "folders": [], "ignore_files": [], "warn_on_project_changes": False, "projects_file": "%USERPROFILE%\\.claude.json",
            "state_file": "history\\agent_instructions.json"}
OWN = (".claude/rules/**/*.md", ".claude/skills/*/SKILL.md", ".claude/agents/**/*.md", ".claude/commands/**/*.md", ".claude/output-styles/*.md")
USER_FILES = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", ".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md", *OWN)
ABOVE = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md")                       # Claude Code also reads these in every folder above the project
PROJECT_FILES = (*ABOVE, ".claude/CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".clinerules", ".clinerules/**/*.md", ".cursor/rules/**/*.mdc",
                 ".github/copilot-instructions.md", ".github/instructions/**/*.md", *OWN)
MAX_PROJECTS, MAX_FILES, MAX_BYTES = 200, 1000, 1_000_000
AGAIN = 900                                                                  # seconds until an unchanged file is read again

REMEDIATION = ("Open the file and read the line. If the text is hidden, delete the line and type it again, and find out where the file came from. If you wrote it "
               "yourself, press Acknowledge: that finding is then a note, and a new one warns again.")


# ---- which files

def _matches(base: Path, patterns) -> list:
    out = []
    for pattern in patterns:
        try:
            out += [p for p in sorted(base.glob(pattern)) if p.is_file()]
        except (OSError, ValueError):
            continue
    return out


def projects(cfg: dict) -> list:
    """The project folders Claude Code has opened, and your own list. Network folders are left out: they can be slow or away."""
    try:
        data = json.loads(Path(os.path.expandvars(cfg["projects_file"]).replace("\\", os.sep)).read_text(encoding="utf-8-sig"))
        known = data.get("projects") if isinstance(data, dict) else None
    except (OSError, ValueError):
        known = None
    listed = [*(known if isinstance(known, dict) else []), *(os.path.expandvars(str(f)) for f in cfg["folders"])]
    return [Path(f) for f in dict.fromkeys(str(f).replace("\\", "/").rstrip("/") for f in listed) if f and not f.startswith("//")][:MAX_PROJECTS]


def files(cfg: dict, home: Path) -> dict:
    """{path: (name to show, counts for all projects)}"""
    out = {}

    def add(base, patterns, label, wide):
        for path in _matches(base, patterns):
            key = os.path.normcase(os.path.realpath(path))
            shown = f"{label}{path.relative_to(base)}"
            if key not in out and not any(key.endswith(os.path.normcase(str(i).replace("\\", os.sep))) for i in cfg["ignore_files"]):
                out[key] = (shown, wide)

    add(home, USER_FILES, "your user folder: ", True)
    above = set()
    for folder in projects(cfg):
        if not folder.is_dir():
            continue
        add(folder, PROJECT_FILES, f"project {folder.name}: ", False)
        above.update(p for p in folder.parents if p != home and p != p.parent)
    for folder in sorted(above):
        add(folder, ABOVE, f"folder {folder.name}: ", False)
    return dict(list(out.items())[:MAX_FILES])


_read: dict = {}                       # path -> ((size, time of the last change), read at, hash, findings)


def read(path: str) -> tuple:
    """-> (hash, findings). Read again when the file changed, and at the latest after AGAIN seconds."""
    stat = os.stat(path)
    key, now = (stat.st_size, stat.st_mtime_ns), time.monotonic()
    known = _read.get(path)
    if known is None or known[0] != key or now - known[1] >= AGAIN:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_BYTES)
        known = _read[path] = (key, now, hashlib.sha256(raw).hexdigest(), findings_in(raw.decode("utf-8", "replace")))
    return known[2], known[3]


# ---- what is remembered

def _state_path(cfg: dict) -> Path:
    path = Path(str(cfg["state_file"]).replace("\\", os.sep))
    return path if path.is_absolute() else ROOT / path


def load_state(path: Path) -> dict | None:
    """None on the first run. A damaged file is kept aside and counts as a first run."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {"files": {str(k): str(v) for k, v in data["files"].items()}, "acknowledged": [str(i) for i in data["acknowledged"]]}
    except FileNotFoundError:
        return None
    except (ValueError, KeyError, TypeError, AttributeError):
        os.replace(path, path.with_name(f"{path.name}.bad-{datetime.now():%Y%m%d-%H%M%S}"))
        return None


def save_state(path: Path, state: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def _cfg(config: dict) -> dict:
    return {**DEFAULTS, **config.get("checks", {}).get(CHECK_ID, {})}


def look(cfg: dict, home: Path | None = None) -> dict:
    """Everything the result needs. Only the first run writes (it records what is there)."""
    found = files(cfg, home or Path(os.path.expandvars("%USERPROFILE%") if os.name == "nt" else Path.home()))
    now, problems, unread = {}, {}, []
    for path, (shown, _wide) in found.items():
        try:
            now[path], hits = read(path)
        except OSError as exc:
            unread.append(f"{shown} ({type(exc).__name__})")
            continue
        for number, what, mark in hits:
            problems[f"{path}|{what}|{mark}"] = (f"{shown}, line {number}: {what}", what == UNSEEN)
    place = _state_path(cfg)
    state = load_state(place)
    if state is None:
        state = {"files": now, "acknowledged": []}
        if found:
            save_state(place, state)
    before, changes = state["files"], []
    for path in sorted({*before, *now}):
        if path in found and path not in now:
            continue                                                         # there, but it could not be read
        if before.get(path) != now.get(path):
            shown, wide = found.get(path, (os.path.basename(path), False))
            what = "is new" if path not in before else "changed" if path in now else "is gone"
            changes.append((f"{shown} {what} since you last looked", wide or bool(cfg["warn_on_project_changes"])))
    return {"found": found, "now": now, "problems": problems, "unread": unread, "changes": changes, "state": state, "place": place}


def acknowledge(config: dict) -> list:
    """Called by the Acknowledge button: remember the files as they are now and the findings you have seen. Hidden text cannot be acknowledged."""
    seen = look(_cfg(config))
    known = set(seen["state"]["acknowledged"])
    cleared = [text for i, (text, hidden) in seen["problems"].items() if i not in known and not hidden] + [text for text, _loud in seen["changes"]]
    save_state(seen["place"], {"files": {**{p: h for p, h in seen["state"]["files"].items() if p in seen["found"]}, **seen["now"]},
                               "acknowledged": list(seen["problems"])})
    return cleared


def run(config: dict) -> CheckResult:
    cfg = _cfg(config)
    severity = cfg["severity"]
    try:
        seen = look(cfg)
    except OSError as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"The instruction files could not be checked ({type(exc).__name__})")
    if not seen["found"] and not seen["changes"]:
        return CheckResult(CHECK_ID, "SKIP", severity, "No instruction files for AI agents found")
    known = set(seen["state"]["acknowledged"])
    hidden = [f"[!] {text}" for text, is_hidden in seen["problems"].values() if is_hidden]
    open_ = [f"[~] {text}" for i, (text, is_hidden) in seen["problems"].items() if not is_hidden and i not in known] + [f"[~] {t}" for t, loud in seen["changes"] if loud]
    notes = [t for t, loud in seen["changes"] if not loud] + [f"acknowledged: {text}" for i, (text, is_hidden) in seen["problems"].items() if i in known and not is_hidden]
    notes += [f"not checked: {t}" for t in seen["unread"]] + [f"{len(seen['now'])} instruction file(s) checked"]
    if len(seen["found"]) >= MAX_FILES:
        notes.append(f"only the first {MAX_FILES} files were checked")
    if hidden:
        return CheckResult(CHECK_ID, "FAIL", severity, f"{len(hidden)} instruction file line(s) for AI agents hold hidden text", hidden + open_ + notes, remediation=REMEDIATION)
    if open_:
        return CheckResult(CHECK_ID, "WARN", severity, f"{len(open_)} thing(s) to look at in the instruction files of your AI agents", open_ + notes, remediation=REMEDIATION)
    if seen["unread"] and not seen["now"]:
        return CheckResult(CHECK_ID, "ERROR", severity, "None of the instruction files could be read", notes)
    return CheckResult(CHECK_ID, "PASS", severity, f"{len(seen['now'])} instruction file(s) for AI agents: nothing hidden or suspicious", notes)
