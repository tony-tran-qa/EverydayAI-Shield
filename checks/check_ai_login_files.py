"""
Check: ai_login_files
AI tools keep their sign-in (tokens) and their connections (MCP servers, often with a token) in files at well-known places. Who else can open them?

WARN - another account on this PC can read or change such a file, or owns it; or the file is in a synced folder (OneDrive) or on a network
       drive, so copies of it leave this PC. It stays WARN until that is repaired or you press Acknowledge.
PASS - every file found can be opened by you, Windows and administrators only.
ERROR - the permissions of a file could not be read, so there is no answer for it.
SKIP - none of these files is on this PC.

Never opens one of these files: it only looks whether the file is there and what its permissions are. Messages name the tool and the place,
never anything from inside. It finds files that are open to other accounts. It does not see a program that runs as you and reads them.

What you acknowledged is in history\\ai_login_files.json (local, never committed).

Settings (config.json -> checks -> ai_login_files): enabled, severity (HIGH), extra_files (more places, for example "%USERPROFILE%\\\\.tool\\\\login.json";
a * is allowed), synced_folders (more synced folders), state_file.
"""
from __future__ import annotations

import glob
import json
import os
import re
from datetime import datetime
from pathlib import Path

import file_access
from engine import CheckResult

CHECK_ID = "ai_login_files"
ROOT = Path(__file__).resolve().parent.parent
FILES = (
    ("Claude Code", "%USERPROFILE%\\.claude\\.credentials.json"),
    ("Claude Code", "%CLAUDE_CONFIG_DIR%\\.credentials.json"),
    ("Claude Code", "%USERPROFILE%\\.claude.json"),
    ("Claude Code", "%USERPROFILE%\\.claude.json.backup*"),
    ("Claude Desktop", "%APPDATA%\\Claude\\config.json"),
    ("Claude Desktop", "%APPDATA%\\Claude\\claude_desktop_config.json"),
    ("Claude Desktop", "%LOCALAPPDATA%\\Packages\\Claude_*\\LocalCache\\Roaming\\Claude\\config.json"),
    ("Claude Desktop", "%LOCALAPPDATA%\\Packages\\Claude_*\\LocalCache\\Roaming\\Claude\\claude_desktop_config.json"),
    ("Codex", "%USERPROFILE%\\.codex\\auth.json"),
    ("Codex", "%CODEX_HOME%\\auth.json"),
    ("Gemini CLI", "%USERPROFILE%\\.gemini\\oauth_creds.json"),
    ("Cursor", "%APPDATA%\\Cursor\\User\\globalStorage\\state.vscdb"),
    ("VS Code (Copilot and other AI extensions)", "%APPDATA%\\Code\\User\\globalStorage\\state.vscdb"),
    ("Cline", "%APPDATA%\\Code\\User\\globalStorage\\saoudrizwan.claude-dev\\settings\\cline_mcp_settings.json"),
    ("Continue", "%USERPROFILE%\\.continue\\config.json"),
)
SYNCED = ("%OneDrive%", "%OneDriveConsumer%", "%OneDriveCommercial%")
DEFAULTS = {"severity": "HIGH", "extra_files": [], "synced_folders": [], "state_file": "history\\ai_login_files.json"}
REMEDIATION = ("Open the file's Properties, Security tab: only you, SYSTEM and Administrators should be listed. Remove the others, on the folder too, because "
               "the tool may write the file anew. Move it out of a synced folder. If somebody else may have read it, sign out of the tool and sign in again, "
               "and replace the tokens of your MCP servers. If it is meant to be so, press Acknowledge.")


def expand(pattern: str, env, keep=glob.escape) -> str:
    """The pattern with its %NAMES% filled in, '' when one of them is not set. What a name stands for is never read as a pattern."""
    names = {k.upper(): v for k, v in env.items()}
    parts = re.split(r"%([^%]+)%", str(pattern))
    values = [names.get(n.upper(), "") for n in parts[1::2]]
    if not all(values):
        return ""
    return "".join(a + b for a, b in zip([p.replace("\\", os.sep) for p in parts[::2]], [keep(v) for v in values] + [""]))


def find(cfg: dict, env) -> list:
    """[(tool, place as shown, real path)] of the files that are there, each once."""
    out, seen = [], set()
    for tool, pattern in [*FILES, *(("Your list", str(p)) for p in cfg["extra_files"])]:
        for path in sorted(glob.glob(expand(pattern, env), include_hidden=True)):
            real = os.path.realpath(path)
            if os.path.isfile(real) and os.path.normcase(real) not in seen:
                seen.add(os.path.normcase(real))
                shown = pattern if "*" not in pattern.rsplit("\\", 1)[-1] else pattern.rsplit("\\", 1)[0] + "\\" + os.path.basename(path)
                out.append((tool, shown, real))
    return out


def leaves_pc(real: str, cfg: dict, env) -> str:
    if real.startswith("\\\\") and not real.startswith("\\\\?\\"):
        return "is on a network drive"
    for folder in [*SYNCED, *cfg["synced_folders"]]:
        place = expand(folder, env, keep=str)
        if place and os.path.normcase(real).startswith(os.path.normcase(os.path.realpath(place)).rstrip(os.sep) + os.sep):
            return "is in a synced folder"
    return ""


def look(cfg: dict, env=None) -> tuple:
    """-> (files found, {id: problem}, [places whose permissions could not be read])"""
    env = os.environ if env is None else env
    files, problems, unread = find(cfg, env), {}, []
    user = file_access.user_sid() if files else ""
    for tool, shown, real in files:
        said = [leaves_pc(real, cfg, env)]
        try:
            for sid, can in file_access.others(file_access.sddl(real), user):
                said.append(f"belongs to {file_access.name(sid)}" if can == "own" else f"can be opened by {file_access.name(sid)} ({can})")
        except FileNotFoundError:
            continue                                              # gone since it was listed
        except (OSError, ValueError) as exc:
            unread.append(f"{tool}: {shown} ({type(exc).__name__})")
        for text in filter(None, said):
            problems[f"{shown}|{text}"] = f"{tool}: {shown} {text}"
    return files, problems, unread


# ---- what you acknowledged

def _state(cfg: dict) -> Path:
    path = Path(str(cfg["state_file"]).replace("\\", os.sep))
    return path if path.is_absolute() else ROOT / path


def load_state(path: Path) -> list:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))["acknowledged"]
        return [str(x) for x in data]
    except FileNotFoundError:
        return []
    except (ValueError, KeyError, TypeError):
        os.replace(path, path.with_name(f"{path.name}.bad-{datetime.now():%Y%m%d-%H%M%S}"))
        return []


def save_state(path: Path, ids: list):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({"acknowledged": ids}, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _cfg(config: dict) -> dict:
    return {**DEFAULTS, **config.get("checks", {}).get(CHECK_ID, {})}


def refresh(cfg: dict) -> tuple:
    """-> (files, problems, unread, acknowledged). An acknowledgement ends when its problem does."""
    files, problems, unread = look(cfg)
    before = load_state(_state(cfg))
    known = [i for i in before if i in problems]
    if known != before and not unread:
        save_state(_state(cfg), known)
    return files, problems, unread, known


def acknowledge(config: dict) -> list:
    """Called by the Acknowledge button. Returns what was cleared (for the log and the screen)."""
    cfg = _cfg(config)
    _files, problems, _unread, known = refresh(cfg)
    cleared = [text for i, text in problems.items() if i not in known]
    if cleared:
        save_state(_state(cfg), list(problems))
    return cleared


def run(config: dict) -> CheckResult:
    cfg = _cfg(config)
    severity = cfg["severity"]
    try:
        files, problems, unread, known = refresh(cfg)
    except OSError as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"The files could not be checked ({type(exc).__name__})")
    if not files:
        return CheckResult(CHECK_ID, "SKIP", severity, "No login file of a known AI tool on this PC")
    new = [f"[~] {text}" for i, text in problems.items() if i not in known]
    notes = [f"acknowledged: {problems[i]}" for i in known] + [f"not checked: {text}" for text in unread]
    notes += [f"looked at: {tool}: {shown}" for tool, shown, _real in files]
    if new:
        return CheckResult(CHECK_ID, "WARN", severity, f"{len(new)} problem(s) with who can open your AI tools' login files", new + notes, remediation=REMEDIATION)
    if unread:
        return CheckResult(CHECK_ID, "ERROR", severity, f"The permissions of {len(unread)} of {len(files)} login file(s) could not be read", notes)
    if known:
        return CheckResult(CHECK_ID, "PASS", severity, f"{len(files)} AI login file(s) checked, {len(known)} acknowledged problem(s)", notes)
    return CheckResult(CHECK_ID, "PASS", severity, f"{len(files)} AI login file(s): only you, Windows and administrators can open them", notes)
