"""
Check: own_files
What you accepted, acknowledged and switched stands in small files of Shield. A program that runs as you could write in them, and turn a warning off that way. This check tells you when one of them was changed
by something else than Shield.

SKIP  - nothing is watched (only the running window of Shield watches; a program on the command line does not).
PASS  - every one of these files is as Shield left it.
FAIL  - something else changed one: another program, or you with an editor. Check and accept shows what was added, taken out or changed. It was me: it is right as it is. Put it back: as Shield left it.

The running Shield remembers what it wrote in memory, where no file can change it. While Shield was closed, a changed SHA-256 tells it (history\\own_files.json). Watched are the files in which Shield
remembers something (history, baselines) and its settings (config.json, config.local.json). When an update of Shield only added the settings of a new check, the card says so and stays green.
Nothing leaves this PC, and no value from a file is shown, only its name.

Settings (config.json -> checks -> own_files): enabled, severity (HIGH).
"""
from pathlib import Path

import own_files
import review
from engine import CheckResult

CHECK_ID = "own_files"
ROOT = Path(__file__).resolve().parent.parent
SHOWN = 6
WORDS = {"ask": "Did you change this file yourself, or do you know what did? If not, put it back, and look at what else changed at that time.", "accept": "It was me", "refuse": "Put it back"}


def _short(path: str) -> str:
    try:
        return str(Path(path).relative_to(ROOT))
    except ValueError:
        return path


def _when(c) -> str:
    return f"{c.when}" + ("" if c.running else ", while Shield was not running")


def _settled(c) -> bool:
    try:
        return own_files.settle(c.path, c.found)
    except ValueError:                                    # changed again at this moment: the next scan tells both
        return False


def run(config: dict) -> CheckResult:
    severity = (config.get("checks", {}).get(CHECK_ID) or {}).get("severity", "HIGH")
    if not own_files.watching():
        return CheckResult(CHECK_ID, "SKIP", severity, "Nothing is watched now", ["Only the running window of Shield watches its own files."])
    found, notes = [], []
    for c in own_files.look():
        if c.only_new_checks and _settled(c):
            notes += [f"{_short(c.path)} got the settings of a new check: {', '.join(w.split(own_files.SEP)[-1] for w in c.what)}"]
        else:
            found.append(c)
    if not found:
        return CheckResult(CHECK_ID, "PASS", severity, f"{own_files.watching()} file(s) in which Shield keeps what you decided are as Shield left them", notes)
    lines = []
    for c in found[:SHOWN]:
        lines += [f"[!] {_short(c.path)} ({_when(c)})", *(f"      {w}" for w in c.what[:SHOWN])]
    return CheckResult(CHECK_ID, "FAIL", severity, f"{len(found)} file(s) of Shield were changed, and not by Shield", lines + ([f"... and {len(found) - SHOWN} more"] if len(found) > SHOWN else []) + notes,
                       remediation="Press Check and accept. It shows what changed. When it was not you, put it back: something may want a warning to stay away.")


def review_items(config: dict) -> list:
    return [review.Item(f"{c.path}|{c.found}", f"{_short(c.path)} was changed, and not by Shield", (("When", _when(c)), ("File", c.path)),
                        "\n".join(c.what) or "What changed in it cannot be told: Shield does not have the content from before.",
                        "it is right as it is now, and it is watched again from here", refuse="It is as Shield left it again" if own_files.can_put_back(c) else "") for c in own_files.look()]


def review_accept(config: dict, item, reason: str) -> bool:
    if not (reason or "").strip():
        raise review.ReviewError("Type a reason first: a few words are enough.")
    path, _bar, found = item.key.rpartition("|")
    try:
        return own_files.settle(path, found)
    except ValueError:
        raise review.ReviewError("Something changed it again while this window was open. Close it and look again.") from None


def review_refuse(config: dict, item, reason: str) -> bool:
    path, _bar, found = item.key.rpartition("|")
    try:
        own_files.put_back(path, found)
    except (OSError, ValueError) as exc:
        raise review.ReviewError(f"It could not be put back ({type(exc).__name__}). Something wrote in it again. Close this window and look again.") from None
    return True
