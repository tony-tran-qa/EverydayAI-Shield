"""
Check: command_approvals
Did every command of an AI tool that needed your approval carry one? Windows logs each command, EverydayAI-Handler collects them, and this check compares them with your approvals log.

An AI tool puts two lines in a command: the number of your approval (# approval A-0007), and who gave the command and why (# who: My chat | why: runs the tests). A line is only the AI
tool's own word. So the number must exist in the approvals log, cover this kind of action, and be valid at that minute. Which actions need an approval is decided by fixed rules
(ai_evidence/needs.toml): publishing, deleting a folder, installing, settings, services and tasks, sending data, administrator rights, reading your activity log.

SKIP  - there is no AI Activity log (set activity_dir).
PASS  - every command that needed an approval has a valid one, or you said that you know about it.
WARN  - a command needed your approval and has none. Check and accept shows it, word for word.
ERROR - the log or the approvals could not be read.

It looks at the last 24 hours, and at nothing from before its own first scan. What an AI tool does in its vendor's cloud leaves no record on this PC and cannot be seen here.
Read-only; the card shows the time, the kind and the name, never the text. What you know about is in history\\command_approvals.json.

Settings (config.json -> checks -> command_approvals): enabled, severity (MEDIUM), activity_dir (default: the one of ai_activity_chain), hours (24).
"""
import json
import os
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import approvals
import review
import signed_approvals
from ai_evidence import linking, said
from ai_evidence.activity import ACTIONS, SELF_REPORTED, is_ai
from ai_sanity.sources import DayFileSource
from engine import CheckResult
from own_signature.book import BookError

CHECK_ID = "command_approvals"
HISTORY = Path(__file__).resolve().parent.parent / "history"
KNOWN, SINCE = HISTORY / "command_approvals.json", HISTORY / "command_approvals_since.json"
DEFAULT_DIR = "%USERPROFILE%\\EverydayAI-Handler\\ai-activity"
SAME = timedelta(minutes=5)                           # the start of a program, its script and the system monitor are one command when the process is the same
SHOWN = 12
WORDS = {"ask": "Did you want this, or do you know why it ran?", "accept": "I know about it"}
_cache: dict = {}                                     # the last look at the day files: read again only when one of them changed


@dataclass
class Command:
    when: datetime
    key: str
    text: str
    who: str = ""
    needs: set = field(default_factory=set)
    tags: set = field(default_factory=set)
    state: str = ""                                   # why it has no valid approval; "" when it has one, or needs none
    strength: str = ""


def _cfg(config: dict) -> dict:
    checks = config.get("checks", {})
    return {"severity": "MEDIUM", "hours": 24, "activity_dir": (checks.get("ai_activity_chain") or {}).get("activity_dir") or DEFAULT_DIR, **(checks.get(CHECK_ID) or {})}


def _now() -> datetime:
    return datetime.now().astimezone()


def _log() -> approvals.ApprovalLog:
    return approvals.ApprovalLog()


def _since(now: datetime) -> datetime:
    """When this check looked for the first time: what was before is not asked about."""
    try:
        return datetime.fromisoformat(json.loads(SINCE.read_text(encoding="utf-8"))["since"]).astimezone()
    except (OSError, ValueError, KeyError, TypeError):
        SINCE.parent.mkdir(parents=True, exist_ok=True)
        SINCE.write_text(json.dumps({"since": now.isoformat(timespec="seconds")}), encoding="utf-8")
        return now


def commands(rows, needs) -> list:
    """These records of AI tools, as commands: records of one process within five minutes, or with the same text, are one."""
    out, last = [], {}
    for r in sorted((r for r in rows if r.source in ACTIONS and r.source != SELF_REPORTED), key=lambda r: r.ts):
        keys = [k for k in (("pid", r.pid) if r.pid else None, ("text", r.command_sha1 or r.command)) if k]
        one = next((last[k] for k in keys if k in last and r.ts - last[k].when <= SAME), None)
        if one is None:
            one = Command(r.ts, f"{r.command_sha1 or r.record_id}|{r.ts:%Y%m%d%H%M%S}", r.command)
            out.append(one)
        one.who = one.who or said.who(r.command)
        one.needs |= set(linking.needs_of(r.command, needs))
        one.tags |= set(linking.tags_of(r.command))
        last.update({k: one for k in keys})
    return out


def _rows(folder: Path) -> tuple:
    """(records of AI tools in the last two day files, what went wrong)"""
    files = sorted(folder.glob("ai-activity-*.jsonl"))[-2:]
    key = (str(folder), tuple((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in files))
    if _cache.get("key") != key:
        source = DayFileSource(folder, max_files=2)
        rows = [r for r in source.records() if is_ai(r.actor)]
        if source.problem:
            return rows, source.problem
        _cache.update(key=key, rows=rows)
    return _cache["rows"], ""


def look(config: dict) -> tuple:
    """-> ([Command], what went wrong). OSError or BookError when it cannot be told."""
    cfg, now = _cfg(config), _now()
    rows, problem = _rows(Path(os.path.expandvars(cfg["activity_dir"])))
    start, needs, log = max(_since(now), now - timedelta(hours=float(cfg["hours"]))), linking.load_needs(), _log()
    found, wrong = [c for c in commands(rows, needs) if c.when >= start], log.problem()
    given = [] if wrong else log.rows()
    actions = [(c, linking.Action(c.when, c.key, sorted(c.needs), sorted(c.tags), "")) for c in found if c.needs]
    linking.resolve([a for _c, a in actions], given, signed_approvals.states(given, signed_approvals.book_of(log))[0])
    for c, a in actions:
        c.state, c.strength = a.state, a.strength
    return found, problem or (f"the approvals log: {wrong}" if wrong else "")


def _open(found) -> list:
    known = review.load_known(KNOWN)
    return [c for c in found if c.state and c.key not in known]


def _titles() -> dict:
    return {i: title for i, title, *_rest in linking.load_needs()}


def _line(c: Command, titles: dict) -> str:
    return f"{c.when.astimezone():%Y-%m-%d %H:%M} {', '.join(titles[n] for n in sorted(c.needs))}: {c.state}. " + (f"It says it is from {c.who}" if c.who else "It does not say who gave it")


def run(config: dict) -> CheckResult:
    cfg = _cfg(config)
    folder = Path(os.path.expandvars(cfg["activity_dir"]))
    if not folder.is_dir() or not any(folder.glob("ai-activity-*.jsonl")):
        return CheckResult(CHECK_ID, "SKIP", cfg["severity"], "There is no AI Activity log to look at", ["EverydayAI-Handler keeps it. Its folder: checks -> ai_activity_chain -> activity_dir."])
    try:
        found, wrong = look(config)
        left, titles = _open(found), _titles()
    except (OSError, ValueError, BookError, review.ReviewError) as exc:
        return CheckResult(CHECK_ID, "ERROR", cfg["severity"], f"The commands could not be compared with your approvals ({type(exc).__name__})", [])
    if wrong:
        return CheckResult(CHECK_ID, "ERROR", cfg["severity"], "The commands could not be compared with your approvals", [wrong])
    need, who = [c for c in found if c.needs], Counter(c.who for c in found)
    silent = who.pop("", 0)
    notes = [f"{len(found)} command(s) of AI tools on this PC in the last {float(cfg['hours']):g} hours, since {_since(_now()):%Y-%m-%d %H:%M} at the earliest"]
    notes += ["who gave them, in their own words: " + ", ".join([f"{name} ({n})" for name, n in who.most_common(8)] + ([f"not said ({silent})"] if silent else []))] if found else []
    ways = Counter(c.strength for c in need if not c.state)
    notes += [f"{len(need)} needed your approval; {sum(ways.values())} have a valid one" + (f" ({', '.join(f'{n} {w}' for w, n in ways.items())})" if ways else "")] if need else []
    notes += [f"{n} without one, and you know about it"] if (n := sum(bool(c.state) for c in need) - len(left)) else []
    notes += ["Work in a vendor's cloud leaves no record on this PC and is not counted."]
    if left:
        return CheckResult(CHECK_ID, "WARN", cfg["severity"], f"{len(left)} command(s) of an AI tool needed your approval and have none",
                           [f"[~] {_line(c, titles)}" for c in left[:SHOWN]] + ([f"... and {len(left) - SHOWN} more"] if len(left) > SHOWN else []) + notes,
                           remediation="Press Check and accept: it shows each command, word for word. When you know about it, say so with a few words. When you do not, ask the AI tool in the chat it came from.")
    return CheckResult(CHECK_ID, "PASS", cfg["severity"], "Every command that needed your approval has one" if need else "No command of an AI tool needed your approval", notes)


def review_items(config: dict) -> list:
    try:
        found, _wrong = look(config)
        left, titles = _open(found), _titles()
    except (OSError, ValueError, BookError) as exc:
        raise review.ReviewError(f"The commands could not be read ({type(exc).__name__}).") from None
    return [review.Item(c.key, f"{', '.join(titles[n] for n in sorted(c.needs))}: {c.state}",
                        (("When", f"{c.when.astimezone():%Y-%m-%d %H:%M:%S}"), ("Who, by its own word", c.who or "not said"), ("Approval in it", ", ".join(sorted(c.tags)) or "none")),
                        c.text, "This one command is not shown again. It gives no permission: the next one is reported again.", events=(c.key,)) for c in left]


def review_accept(config: dict, item, reason: str) -> bool:
    return review.know(KNOWN, item, reason)
