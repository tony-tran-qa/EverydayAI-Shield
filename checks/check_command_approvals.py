"""
Check: command_approvals
Did every command of an AI tool that needed your approval carry one? Windows logs each command, EverydayAI-Handler collects them, and this check compares them with your approvals log.

An AI tool puts two lines in a command: the number of your approval (# approval A-0007), and who gave the command and why (# who: My chat | why: runs the tests). A line is only the AI
tool's own word. So the number must exist in the approvals log, cover this kind of action, and be valid at that minute. Which actions need an approval is decided by fixed rules
(ai_evidence/needs.toml): publishing, deleting a folder, installing, settings, services and tasks, sending data, administrator rights, reading your activity log.

You can sign once what a chat may delete and stop, where, and until when (chat_permits.py, the button Sign what a chat may do...). A command of that chat inside these limits needs no number.
The name of the chat is the command's own word, so the limits are what counts, and only deletes and stops can be allowed ahead.

A chat can also ask for one thing at a time (python -m ai_evidence.ask). Then the question and exactly the command stand here, and in the one window for all signatures. Your yes is signed
at the moment you give it, Shield writes the approval, and it counts for that command and for no other. No needs no PIN.

SKIP  - there is no AI Activity log (set activity_dir).
PASS  - every command that needed an approval has a valid one, or you said that you know about it.
WARN  - a command needed your approval and has none (Check and accept shows it, word for word), or a chat asks you for something. Or "Not fully checked": the log stands still,
        a source of it could not be read, or only the beginning of a command was kept. What was not seen is named.
ERROR - the log or the approvals could not be read.

It looks at the last 24 hours, and at nothing from before its own first scan. What an AI tool does in its vendor's cloud leaves no record on this PC and cannot be seen here.
Whether the log is complete is told by state.json, which EverydayAI-Handler writes at every collection (each half hour). While the PC sleeps nothing is collected; that time does not count.
Read-only; the card shows the time, the kind and the name, never the text. What you know about is in history\\command_approvals.json.

Settings (config.json -> checks -> command_approvals): enabled, severity (MEDIUM), activity_dir (default: the one of ai_activity_chain), hours (24),
recognize_signed_chats (true; false: what you signed for chats does not count, and every such command is asked about again).
"""
import json
import os
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import approvals
import chat_permits
import desktop_state
import own_files
import review
import signed_approvals
import state_file
from ai_evidence import linking, questions, said
from ai_evidence.activity import ACTIONS, SELF_REPORTED, is_ai
from ai_sanity.sources import DayFileSource
from engine import CheckResult
from own_signature.book import BookError
from process_utils import could_not_look

CHECK_ID = "command_approvals"
HISTORY = Path(__file__).resolve().parent.parent / "history"
KNOWN, SINCE, USE = HISTORY / "command_approvals.json", HISTORY / "command_approvals_since.json", HISTORY / "approval_use.json"
DEFAULT_DIR = "%USERPROFILE%\\EverydayAI-Handler\\ai-activity"
SAME = timedelta(minutes=5)                           # the start of a program, its script and the system monitor are one command when the process is the same
COLLECTED = "state.json"                               # written by EverydayAI-Handler at every collection: when it looked at each source, and how that went
SOURCES = {"ps7": "PowerShell 7", "ps5": "Windows PowerShell", "sysmon": "the programs that were started (Sysmon)", "proc": "the programs that were started (Windows)"}
NEEDED = ("ps7", "ps5")                               # the other two are extras: they need administrator rights, or a program that not everybody has
LATE, PATIENCE = timedelta(hours=2), 40 * 60          # nothing collected for so long, and the PC has been awake for so many seconds since that was seen: enough for a collection
USED_FOR, USES = 300, 200                             # so many approvals, and so many uses of each, are kept for the AI Evidence tab
SHOWN = 12
WORDS = {"ask": "Did you want this, or do you know why it ran?", "accept": "I know about it"}
ACTION = "Sign what a chat may do..."
SIGNS, QUESTION = "What chats ask you for", "question "
BY_PERMIT = "inside what you signed for this chat"
_asked: dict = {}                                     # {chat: its request} and {QUESTION + id: the question}: what was shown; exactly that is signed
_asked_last = {"n": 0}                                # how many chats asked at the last scan
_cache: dict = {}                                     # the last look at the day files: read again only when one of them changed
_late: dict = {}                                      # {the last collection, when it was late: seconds the PC had been awake when that was seen first}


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


def _questions() -> questions.Questions:
    return questions.Questions(log=_log())


def _since(now: datetime) -> datetime:
    """When this check looked for the first time: what was before is not asked about."""
    first = state_file.read(SINCE, lambda data: datetime.fromisoformat(data["since"]).astimezone())
    if first is None:
        state_file.write(SINCE, {"since": now.isoformat(timespec="seconds")})
    return first or now


def _start(cfg: dict, now: datetime) -> datetime:
    return max(_since(now), now - timedelta(hours=float(cfg["hours"])))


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
        _cache.update(key=key, rows=rows, odd=len(source.quarantined), full=source.capped)
    return _cache["rows"], ""


def _collected(folder: Path, now: datetime) -> tuple:
    """-> (when the log was collected last, or None, [what could not be seen]). The file belongs to EverydayAI-Handler: it is only read."""
    try:
        told = json.loads((folder / COLLECTED).read_text(encoding="utf-8"))
        ran = {s: datetime.fromisoformat(told[s]["last_run"]).astimezone() for s in SOURCES if s in told}
        last = max(ran.values())
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None, ["whether the log is complete: what EverydayAI-Handler writes down about each collection cannot be read"]
    out, key, awake = [], last.isoformat(), desktop_state.awake()
    if now - last <= LATE:
        _late.clear()
    elif awake - _late.setdefault(key, awake) >= PATIENCE:
        out.append(f"the commands since {last:%Y-%m-%d %H:%M}: EverydayAI-Handler has not collected them")
    for s in SOURCES:
        state, note = str((told.get(s) or {}).get("status", "")), str((told.get(s) or {}).get("note", ""))
        if state == "error" or (s in NEEDED and state != "ok"):
            out.append(f"the log of {SOURCES[s]}: EverydayAI-Handler could not read it")
        elif "overwritten" in note or "cleared" in note:
            out.append(f"a part of the log of {SOURCES[s]}: " + ("it was cleared" if "cleared" in note else "it was overwritten before EverydayAI-Handler read it"))
    return last, out


def _not_seen(found) -> list:
    """What is missing in the records themselves."""
    cut = sum(all(short for _text, short in c.texts) for c in found)
    return ([f"the end of {cut} long command(s): EverydayAI-Handler keeps only the beginning"] if cut else []) \
        + ([f"{_cache['odd']} line(s) of the log that cannot be read"] if _cache.get("odd") else []) + (["the oldest part of the last two days: the log is too long"] if _cache.get("full") else [])


def _fits(c: Command, permits: dict, needs, at=None) -> bool:
    """Is all of this command inside what was signed for its chat? One that was stored cut short cannot be told."""
    return bool(c.who) and all(not cut and chat_permits.covered(text, at or c.when, permits, needs, c.who) for text, cut in c.texts if linking.needs_of(text, needs))


def look(config: dict) -> tuple:
    """-> ([Command], what went wrong). OSError or BookError when it cannot be told."""
    cfg, now = _cfg(config), _now()
    rows, problem = _rows(Path(os.path.expandvars(cfg["activity_dir"])))
    start, needs, log = _start(cfg, now), linking.load_needs(), _log()
    found, wrong = [c for c in commands(rows, needs) if c.when >= start], log.problem()
    given = [] if wrong else log.rows()
    permits = _chats().permits() if cfg["recognize_signed_chats"] else {}
    actions = [(c, linking.Action(c.when, c.key, sorted(c.needs), sorted(c.tags), "", strength=BY_PERMIT if not c.tags and _fits(c, permits, needs) else "",
                                  exact=frozenset(linking.exact(text) for text, _cut in c.texts))) for c in found if c.needs]
    linking.resolve([a for _c, a in actions], given, signed_approvals.states(given, signed_approvals.book_of(log))[0])
    covers, titles = {r["id"]: set(map(str, r.get("covers") or ())) for r in reversed(given) if r.get("id") and r.get("covers")}, {i: title for i, title, *_rest in needs}
    for c, a in actions:
        c.state, c.strength = a.state, a.strength
        if c.state == "does not cover this" and (more := c.needs - set().union(*(covers.get(t, set()) for t in c.tags))):
            c.state = "does not cover: " + ", ".join(titles[n] for n in sorted(more))
    return found, problem or (f"the approvals log: {wrong}" if wrong else "")


def _write_use(found, left, start: datetime) -> None:
    """What each numbered approval was used for, so the AI Evidence tab can say it without reading the log: {number: [[when, the command's key, what does not fit or "", the owner knows about it]]}.
    Times, keys and kinds only. A use from before `start` stays as it was seen last, because the log is not read that far back."""
    if not own_files.watching():                                          # a scan on the command line: the running window would report the file as changed by something else
        return
    log, waits = _log(), {c.key for c in left}
    given = [] if log.problem() else log.rows()
    numbers = [r["id"] for r in given if r.get("id")]
    try:
        known, before = review.load_known(KNOWN), state_file.read(USE, _uses) or {}
        after = {n: [[w, k, s, bool(s) and (done or k in known)] for w, k, s, done in before.get(n, ()) if datetime.fromisoformat(w).astimezone() < start] for n in list(dict.fromkeys(numbers))[-USED_FOR:]}
        for c in found:
            for tag in c.tags & after.keys():
                after[tag].append([c.when.astimezone().isoformat(timespec="seconds"), c.key, c.state, bool(c.state) and c.key not in waits])
        after = {n: rows[-USES:] for n, rows in after.items()}
        if after != before:
            state_file.write(USE, after, indent=None)
    except (OSError, review.ReviewError):
        pass                                                              # only a help for reading: the card itself does not depend on it


def _uses(data: dict) -> dict:
    """The file as it is written now, or as it was before December 25, 2026, without the single uses: {"used", "last", "wrong"}."""
    return {n: [[str(w), str(k), str(s), bool(done)] for w, k, s, done in u] if isinstance(u, list) else
            [[u["last"], f"{n}|{i}", (u["wrong"] + [""] * u["used"])[i], False] for i in range(max(u["used"], len(u["wrong"])))] for n, u in data.items()}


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
        left, titles, chats, waits = _open(found), _titles(), _chats().look(), _questions().waiting()
        _asked_last["n"] = sum(bool(f.request) for f in chats) + len(waits)
    except (OSError, ValueError, BookError, review.ReviewError) as exc:
        return CheckResult(CHECK_ID, "ERROR", cfg["severity"], f"The commands could not be compared with your approvals ({type(exc).__name__})", [])
    if wrong:
        return CheckResult(CHECK_ID, "ERROR", cfg["severity"], "The commands could not be compared with your approvals", [wrong])
    _write_use(found, left, _start(cfg, _now()))
    last, missed = _collected(folder, _now())
    for what in missed + _not_seen(found):
        could_not_look(what)
    need, who = [c for c in found if c.needs], Counter(c.who for c in found)
    silent = who.pop("", 0)
    notes = [f"{len(found)} command(s) of AI tools on this PC in the last {float(cfg['hours']):g} hours, since {_since(_now()):%Y-%m-%d %H:%M} at the earliest"]
    notes += [f"The log was collected last at {last:%Y-%m-%d %H:%M}"] if last else []
    notes += ["who gave them, in their own words: " + ", ".join([f"{name} ({n})" for name, n in who.most_common(8)] + ([f"not said ({silent})"] if silent else []))] if found else []
    ways = Counter(c.strength for c in need if not c.state)
    notes += [f"{len(need)} needed your approval; {sum(ways.values())} have a valid one" + (f" ({', '.join(f'{n} {w}' for w, n in ways.items())})" if ways else "")] if need else []
    notes += [f"{n} without one, and you know about it"] if (n := sum(bool(c.state) for c in need) - len(left)) else []
    notes += ["What you signed for chats is switched off now (recognize_signed_chats): it does not count"] if any(f.permit for f in chats) and not cfg["recognize_signed_chats"] else []
    notes += [f"{f.name} may {chat_permits.spoken(vars(f.permit))}, " + (f"until {f.permit.until.astimezone():%Y-%m-%d %H:%M}" if f.permit.until >= _now() else "but that has ended") for f in chats if f.permit]
    notes += ["Work in a vendor's cloud leaves no record on this PC and is not counted."]
    asks = [f"[~] {q['who']} asks for your yes: {questions.titles(q['covers'])}; for {q['scope']}. It says why: {q['why']}" for q in waits.values()]
    asks += [f"[~] {f.name} would like to {chat_permits.spoken(f.request)}, for {f.request['days']} day(s). It says why: {f.request['why']}" for f in chats if f.request]
    asks += [f"[~] {f.name}: {f.problem}" for f in chats if f.problem]
    if asks and not left:
        return CheckResult(CHECK_ID, "WARN", cfg["severity"], "A chat asks for your yes" if waits else "A chat asks what it may do without asking each time" if any(f.request for f in chats) else "What you signed for a chat does not count", asks + notes,
                           remediation=f"{ACTION} shows it. If you do not know the chat, do not sign it: press No there.")
    if left:
        return CheckResult(CHECK_ID, "WARN", cfg["severity"], f"{len(left)} command(s) of an AI tool needed your approval and have none",
                           [f"[~] {_line(c, titles)}" for c in left[:SHOWN]] + ([f"... and {len(left) - SHOWN} more"] if len(left) > SHOWN else []) + asks + notes,
                           remediation=(f"{ACTION} shows what this chat may do from now on; when you sign it, such a command is not asked about again. " if any(f.request for f in chats) else "") + "Press Check and accept: it shows each command, word for word. When you know about it, say so with a few words. When you do not, ask the AI tool in the chat it came from.")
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


# ---- sign once what a chat may do (to_sign.py)

def waiting() -> int:
    return _asked_last["n"]


def _wants(r: dict) -> str:
    return "\n".join([f"  delete things inside  {d}" for d in r["delete"]] + [f"  stop the program  {p}" for p in r["programs"]])


def sign_choices(config: dict) -> list:
    """[(key, text)]: the questions that need an answer now, then what chats may do from now on. Each of those says how many of the commands that wait now would have been inside the limits."""
    _asked.clear()
    waits = {QUESTION + i: q for i, q in _questions().waiting().items()}
    asked = [f.request for f in _chats().look() if f.request]
    left = _open(look(config)[0]) if asked else []
    _asked.update({**waits, **{r["name"]: r for r in asked}})
    out = [(key, questions.shown(q)) for key, q in waits.items()]
    for r in asked:
        mine = [c for c in left if c.who == r["name"]]
        fit = len(_inside(mine, r))
        out.append((r["name"], f"{r['name']} would like to do this without asking each time, for {r['days']} day(s):\n\n{_wants(r)}\n\nIt says why: {r['why']}\n\n"
                    + (f"Of its {len(mine)} command(s) that wait on this card now, {fit} would have been inside these limits. They are marked as known.\n\n" if mine else "")
                    + "Yes: Shield does not ask about such a command any more. Everything else still needs your yes: publishing, installing, settings, sending data, administrator rights, your activity log, and deletes "
                    "or stops that go further or cannot be told for certain. The name of a chat is only its own word, so allow no more than you would allow any AI tool on this PC."))
    return out


def _inside(found, request: dict) -> list:
    """Those of these commands that this request would have covered."""
    now, needs = _now(), linking.load_needs()
    trial = {request["name"]: [chat_permits.Permit(request["name"], tuple(request["delete"]), tuple(request["programs"]), "", now, now)]}
    return [c for c in found if _fits(c, trial, needs, now)]


def part(config: dict, names) -> list:
    ids, requests = [n.removeprefix(QUESTION) for n in names if n.startswith(QUESTION)], [_asked[n] for n in names if n in _asked and not n.startswith(QUESTION)]
    return ([_questions().part(ids)] if ids else []) + ([_chats().part(requests)] if requests or not ids else [])


def signed(config: dict, names, line) -> list:
    """The questions are gone. Approvals are written down, and commands from before that are inside the limits of a chat are known."""
    out = [f"{row['id']}: {row['app']} may go on. It is in the approvals log, signed." for p in line.parts if p.kind == questions.KIND for row in _questions().answered(p)]
    requests = [_asked[n] for n in names if n in _asked and not n.startswith(QUESTION)]
    _chats().answered(requests)
    before = [c for r in requests for c in _inside(_open(look(config)[0]), r)]
    for c in before:
        review.know(KNOWN, review.Item(c.key, "", (), "", events=(c.key,)), f"It ran before {line.number} was signed, and is inside its limits")
    return out + ([f"{len(before)} command(s) from before are marked as known."] if before else [])


def refuse(config: dict, name: str) -> str:
    if name.startswith(QUESTION):
        return f"{_questions().refuse(name.removeprefix(QUESTION))['app']} gets a no. It is in the approvals log."
    _chats().refuse(name)
    return f"{name}: its question is gone, and it is allowed nothing. The chat can ask again."


def in_force(config: dict) -> list:
    return [(f.name, f"{f.name} may {chat_permits.spoken(vars(f.permit))}, until {f.permit.until.astimezone():%Y-%m-%d %H:%M}.\n\nIt says why: {f.permit.why}\n\nWhen you take it back, each such command needs your yes again. The chat can ask again.")
            for f in _chats().look() if f.permit and f.permit.until > _now()]


def take_back(config: dict, name: str) -> str:
    return f"{name}: its permission has ended." if _chats().end(name) else "There was nothing to end."
