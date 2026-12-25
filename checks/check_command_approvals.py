"""
Check: command_approvals
Did every command of an AI tool that needed your approval carry one? Windows logs each command, EverydayAI-Handler collects them, and this check compares them with your approvals log.

An AI tool puts two lines in a command: the number of your approval (# approval A-0007), and who gave the command and why (# who: My chat | why: runs the tests). A line is only the AI
tool's own word. So the number must exist in the approvals log, cover this kind of action, and be valid at that minute. Which actions need an approval is decided by fixed rules
(ai_evidence/needs.toml): publishing, deleting a folder, installing, settings, services and tasks, sending data, administrator rights, reading your activity log.

You can sign once what a chat may delete and stop, where, and until when (chat_permits.py, the button Sign what a chat may do...). A command of that chat inside these limits needs no number.
The name of the chat is the command's own word, so the limits are what counts, and only deletes and stops can be allowed ahead.

SKIP  - there is no AI Activity log (set activity_dir).
PASS  - every command that needed an approval has a valid one, or you said that you know about it.
WARN  - a command needed your approval and has none (Check and accept shows it, word for word), or a chat asks what it may do, or a permission is not the one that you signed.
ERROR - the log or the approvals could not be read.

It looks at the last 24 hours, and at nothing from before its own first scan. What an AI tool does in its vendor's cloud leaves no record on this PC and cannot be seen here.
Read-only; the card shows the time, the kind and the name, never the text. What you know about is in history\\command_approvals.json.

Settings (config.json -> checks -> command_approvals): enabled, severity (MEDIUM), activity_dir (default: the one of ai_activity_chain), hours (24),
recognize_signed_chats (true; false: what you signed for chats does not count, and every such command is asked about again).
"""
import os
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import approvals
import chat_permits
import review
import signed_approvals
import state_file
from ai_evidence import linking, said
from ai_evidence.activity import ACTIONS, SELF_REPORTED, is_ai
from ai_sanity.sources import DayFileSource
from engine import CheckResult
from own_signature.book import BookError

CHECK_ID = "command_approvals"
HISTORY = Path(__file__).resolve().parent.parent / "history"
KNOWN, SINCE, USE = HISTORY / "command_approvals.json", HISTORY / "command_approvals_since.json", HISTORY / "approval_use.json"
DEFAULT_DIR = "%USERPROFILE%\\EverydayAI-Handler\\ai-activity"
SAME = timedelta(minutes=5)                           # the start of a program, its script and the system monitor are one command when the process is the same
SHOWN = 12
WORDS = {"ask": "Did you want this, or do you know why it ran?", "accept": "I know about it"}
ACTION = "Sign what a chat may do..."
BY_PERMIT, END = "inside what you signed for this chat", "end: "
_asked: dict = {}                                     # what the questions were about: exactly that is signed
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
    texts: list = field(default_factory=list)         # (each different text that was logged for it, was it cut short?)


def _cfg(config: dict) -> dict:
    checks = config.get("checks", {})
    return {"severity": "MEDIUM", "hours": 24, "recognize_signed_chats": True, "activity_dir": (checks.get("ai_activity_chain") or {}).get("activity_dir") or DEFAULT_DIR, **(checks.get(CHECK_ID) or {})}


def _now() -> datetime:
    return datetime.now().astimezone()


def _log() -> approvals.ApprovalLog:
    return approvals.ApprovalLog()


def _chats() -> chat_permits.Chats:
    return chat_permits.Chats()


def _since(now: datetime) -> datetime:
    """When this check looked for the first time: what was before is not asked about."""
    first = state_file.read(SINCE, lambda data: datetime.fromisoformat(data["since"]).astimezone())
    if first is None:
        state_file.write(SINCE, {"since": now.isoformat(timespec="seconds")})
    return first or now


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
        if (r.command, r.truncated) not in one.texts:
            one.texts.append((r.command, r.truncated))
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


def _fits(c: Command, permits: dict, needs, at=None) -> bool:
    """Is all of this command inside what was signed for its chat? One that was stored cut short cannot be told."""
    return bool(c.who) and all(not cut and chat_permits.covered(text, at or c.when, permits, needs, c.who) for text, cut in c.texts if linking.needs_of(text, needs))


def look(config: dict) -> tuple:
    """-> ([Command], what went wrong). OSError or BookError when it cannot be told."""
    cfg, now = _cfg(config), _now()
    rows, problem = _rows(Path(os.path.expandvars(cfg["activity_dir"])))
    start, needs, log = max(_since(now), now - timedelta(hours=float(cfg["hours"]))), linking.load_needs(), _log()
    found, wrong = [c for c in commands(rows, needs) if c.when >= start], log.problem()
    given = [] if wrong else log.rows()
    permits = _chats().permits() if cfg["recognize_signed_chats"] else {}
    actions = [(c, linking.Action(c.when, c.key, sorted(c.needs), sorted(c.tags), "", strength=BY_PERMIT if not c.tags and _fits(c, permits, needs) else "")) for c in found if c.needs]
    linking.resolve([a for _c, a in actions], given, signed_approvals.states(given, signed_approvals.book_of(log))[0])
    covers, titles = {r["id"]: set(map(str, r.get("covers") or ())) for r in reversed(given) if r.get("id") and r.get("covers")}, {i: title for i, title, *_rest in needs}
    for c, a in actions:
        c.state, c.strength = a.state, a.strength
        if c.state == "does not cover this" and (more := c.needs - set().union(*(covers.get(t, set()) for t in c.tags))):
            c.state = "does not cover: " + ", ".join(titles[n] for n in sorted(more))
    _write_use(found, given)
    return found, problem or (f"the approvals log: {wrong}" if wrong else "")


def _write_use(found, given) -> None:
    """What each numbered approval was used for, so the AI Evidence tab can say it without reading the log: {number: {"used", "last", "wrong"}}. Numbers, times and kinds only."""
    use = {r["id"]: {"used": 0, "last": "", "wrong": []} for r in given if r.get("lasts") == "limited" and r.get("decision") != "revoked" and r.get("id")}
    for c in found:
        for tag in c.tags & use.keys():
            use[tag].update(used=use[tag]["used"] + 1, last=f"{c.when.astimezone():%Y-%m-%d %H:%M}")
            if c.state and c.state not in use[tag]["wrong"]:
                use[tag]["wrong"].append(c.state)
    try:
        before = state_file.read(USE, dict) or {}
        after = {n: use[n] if use[n]["used"] else before.get(n, use[n]) for n in use}        # what is older than the hours looked at stays as it was
        if after != before:
            state_file.write(USE, after, indent=None)
    except OSError:
        pass                                                              # only a help for reading: the card itself does not depend on it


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
        left, titles, chats = _open(found), _titles(), _chats().look()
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
    notes += ["What you signed for chats is switched off now (recognize_signed_chats): it does not count"] if any(f.permit for f in chats) and not cfg["recognize_signed_chats"] else []
    notes += [f"{f.name} may {chat_permits.spoken(vars(f.permit))}, " + (f"until {f.permit.until.astimezone():%Y-%m-%d %H:%M}" if f.permit.until >= _now() else "but that has ended") for f in chats if f.permit]
    notes += ["Work in a vendor's cloud leaves no record on this PC and is not counted."]
    changed, asks = [f"[~] {f.name}: its permission is not the one that you signed, so it does not count" for f in chats if f.changed], []
    asks = [f"[~] {f.name} would like to {chat_permits.spoken(f.request)}, for {f.request['days']} day(s). It says why: {f.request['why']}" for f in chats if f.request]
    asks += [f"[~] {f.name}: {f.problem}" for f in chats if f.problem]
    if (changed or asks) and not left:
        return CheckResult(CHECK_ID, "WARN", cfg["severity"], "A permission is not the one that you signed" if changed else "A chat asks what it may do without asking each time", changed + asks + notes,
                           remediation=f"{ACTION} asks you about each one. If you do not know the chat, do not allow it, and delete its file in {_chats().root}.")
    if left:
        return CheckResult(CHECK_ID, "WARN", cfg["severity"], f"{len(left)} command(s) of an AI tool needed your approval and have none",
                           [f"[~] {_line(c, titles)}" for c in left[:SHOWN]] + ([f"... and {len(left) - SHOWN} more"] if len(left) > SHOWN else []) + changed + asks + notes,
                           remediation=(f"{ACTION} asks you what this chat may do from now on; then such a command is not asked about again. " if any(f.request for f in chats) else "") + "Press Check and accept: it shows each command, word for word. When you know about it, say so with a few words. When you do not, ask the AI tool in the chat it came from.")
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


# ---- the button: sign once what a chat may do

def action_choices(config: dict) -> list:
    """[(chat, question)]: one yes for each, one PIN for all. Each question says how many of the commands that wait now would have been inside the limits. When no chat asks: which permission to end."""
    _asked.clear()
    try:
        chats = _chats().look()
        asked = [f.request for f in chats if f.request]
        left = _open(look(config)[0]) if asked else []
    except (OSError, ValueError, BookError, review.ReviewError):
        return []
    if not asked:
        return [(END + f.name, f"No chat asks for anything now.\n\n{f.name} may {chat_permits.spoken(vars(f.permit))}, until {f.permit.until.astimezone():%Y-%m-%d %H:%M}.\n\nEnd this permission now? It needs no PIN. The chat can ask again.") for f in chats if f.permit and f.permit.until > _now()]
    _asked.update({r["name"]: r for r in asked})
    out = []
    for r in asked:
        mine = [c for c in left if c.who == r["name"]]
        fit = len(_inside(mine, r))
        out.append((r["name"], f"{r['name']} would like to do this without asking each time, for {r['days']} day(s):\n\n"
                    + "\n".join([f"  delete things inside  {d}" for d in r["delete"]] + [f"  stop the program  {p}" for p in r["programs"]]) + f"\n\nIt says why: {r['why']}\n\n"
                    + (f"Of its {len(mine)} command(s) that wait on this card now, {fit} would have been inside these limits. They are marked as known.\n\n" if mine else "")
                    + "Yes: Shield does not ask about such a command any more. Everything else still needs your yes: publishing, installing, settings, sending data, administrator rights, your activity log, and deletes "
                    "or stops that go further or cannot be told for certain. The name of a chat is only its own word, so allow no more than you would allow any AI tool on this PC.\n\nAfter your answers Windows asks for your PIN, finger or face, once for all."))
    return out


def _inside(found, request: dict) -> list:
    """Those of these commands that this request would have covered."""
    now, needs = _now(), linking.load_needs()
    trial = {request["name"]: [chat_permits.Permit(request["name"], tuple(request["delete"]), tuple(request["programs"]), "", now, now)]}
    return [c for c in found if _fits(c, trial, needs, now)]


def action(config: dict, chosen) -> tuple:
    ending = [name.removeprefix(END) for name in chosen if name.startswith(END)]
    if ending:
        try:
            return True, [f"{name}: its permission has ended." for name in ending if _chats().end(name)] or ["There was nothing to end."]
        except OSError as exc:
            return False, [f"It could not be ended ({type(exc).__name__}). Delete its file in {_chats().root}."]
    requests = [_asked[name] for name in chosen if name in _asked]
    try:
        signed, permits = _chats().allow(requests)
    except (OSError, BookError) as exc:
        return False, [f"{exc if isinstance(exc, BookError) else type(exc).__name__}." + (" Make it on the card Own Signature first." if "no key yet" in str(exc) else "")]
    lines = [f"{signed.number}: {signed.text}."]
    try:
        before = [c for r in requests for c in _inside([c for c in _open(look(config)[0]) if c.who == r["name"]], r)]
        for c in before:
            review.know(KNOWN, review.Item(c.key, "", (), "", events=(c.key,)), f"It ran before {signed.number} was signed, and is inside its limits")
        lines += [f"{len(before)} command(s) from before are marked as known."] if before else []
    except (OSError, ValueError, BookError, review.ReviewError) as exc:
        lines.append(f"The commands from before could not be marked ({type(exc).__name__}). Look at them with Check and accept.")
    return True, lines
