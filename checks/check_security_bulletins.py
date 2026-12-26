"""
Check: security_bulletins
Does a newly published weakness concern this PC? The checks it runs are data that came from bulletins (Microsoft, CISA, OSV) or from you, and that you
left switched on. A scan compares them with what is installed here: it reads this PC only, uses no network and no AI, and reads only the parts a check needs.

New checks are made when you press "Check the bulletins now" on the card (or run `python -m bulletins`). That downloads the public lists, compares them
with this PC, and writes a check for each weakness that applies. It is on at once. If one is wrong for this PC, "Leave one out..." on the card ends it.

FAIL - a check that is on applies here, and the weakness is used in attacks or the package is malicious.
WARN - a check that is on applies here; a draft (from an older version of Shield) waits for you; the last look is older than remind_days; or a source could not be read then.
PASS - nothing that is on applies, or only a weakness without a fix in a package that Shield itself needs: there is nothing to do then, the details name it, and Shield
       asks for a new look every week, because a fix may be there. SKIP - the bulletins have not been looked at yet. ERROR - the file with the checks cannot be read.

Settings (config.json -> checks -> security_bulletins): enabled, severity (HIGH), remind_days (30; 0 = never remind),
look_every_days (0 = only when you press the button; 1 = Shield looks by itself once a day, in the background).
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import review
from bulletins import inventory, research, rules, upgrade
from engine import CheckResult
from process_utils import could_not_look, popen_hidden, run_hidden

CHECK_ID = "security_bulletins"
ROOT = Path(__file__).resolve().parent.parent
DEFAULTS = {"severity": "HIGH", "remind_days": 30, "look_every_days": 0}
ACTION = "Check the bulletins now"
ACTION_QUESTION = ("Shield downloads the public lists of Microsoft, CISA and OSV and compares them with this PC. The first time that can be 100 MB, or 300 MB with npm packages; "
                   "later only what has changed.\n\nNothing about this PC is sent. For a program whose name is on the CISA list, the number of the weakness is asked for.\n\n"
                   "It takes a few minutes. You can go on working. Start?")
TIME_LIMIT = 1800
SHOWN = 20
TRY_AGAIN = 6 * 3600                             # after a look by itself: not sooner than this, also when it was cut off or the PC was offline
QUIETLY = 0x00000008 | 0x08000000 | 0x00004000   # detached, no window, below normal priority
WAIT_DAYS = 7                                    # how often to look for a fix that was not there yet
_open = {"hits": 0, "drafts": 0}                 # what the last scan found, for the button on the card
WORDS = {"ask": "This is a draft of a new check. Switch it on, and every scan looks for it. Leave it out if it does not concern you.",
         "accept": "Switch on", "refuse": "Leave out", "reason": "Reason (needed to leave out):", "accept_needs_reason": False}
PARTS = {"windows": "the Windows version", "program": "the installed programs", "python": "the Python packages", "npm": "the npm packages", "setting": "the Windows settings"}


def _look(on, here) -> tuple:
    """([(rule, what was found)], the parts that could not be read)"""
    hits, closed = [], set()
    for r in on:
        if r.kind in closed:
            continue
        try:
            found = rules.applies(r, here)
        except (OSError, ValueError, ImportError, AttributeError):
            closed.add(r.kind)
            continue
        if found:
            hits.append((r, found))
    return hits, closed


def _nothing_to_do(rule, needed) -> bool:
    """No version has the fix, and the package cannot be removed because Shield needs it."""
    return rule.kind == "python" and rule.source != rules.OWN and not rule.urgent and rule.name in needed and not any(r.get("below") for r in rule.ranges)


def _inventory(config):
    from bulletins.__main__ import lockfiles
    return inventory.Inventory(lockfiles(config))


def _days_ago(when: str) -> int:
    return (datetime.now().astimezone() - datetime.fromisoformat(when).astimezone()).days


def _every(cfg) -> int:
    value = cfg["look_every_days"]
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def look_by_itself(cfg, last, start=popen_hidden, now=time.time) -> bool:
    """Start a look in the background when the owner wants that and one is due. It is its own process, so a scan never waits for the network. True when one was started."""
    days, mark = _every(cfg), rules.default_folder() / "auto_look.started"
    if not days or (last and _days_ago(last["when"]) < days and not last["missed"]):
        return False
    try:
        if 0 <= now() - mark.stat().st_mtime < TRY_AGAIN:
            return False
    except OSError:
        pass
    try:
        mark.parent.mkdir(parents=True, exist_ok=True)
        mark.write_text("", encoding="utf-8")                                        # first: without this mark every scan would start one
        os.utime(mark, (now(), now()))
        exe = Path(sys.executable)
        start([str(exe.with_name("python.exe") if exe.name.lower() == "pythonw.exe" else exe), "-B", "-m", "bulletins", "auto"], cwd=str(ROOT), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
              stderr=subprocess.DEVNULL, close_fds=True, creationflags=QUIETLY if os.name == "nt" else 0)
        return True
    except OSError:
        could_not_look("the look at the bulletins could not be started")
        return False


def _fresh(last) -> bool:
    """Was every source read within the last week?"""
    try:
        return _days_ago(last["complete"]) < WAIT_DAYS
    except (KeyError, ValueError, TypeError):
        return False


def run(config: dict) -> CheckResult:
    cfg = {**DEFAULTS, **(config.get("checks", {}).get(CHECK_ID) or {})}
    severity, last = cfg["severity"], research.last_look()
    try:
        every = rules.Store().load()
    except rules.RuleError as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"The checks from bulletins cannot be used: {exc}", remediation=f"Look at {rules.Store().path}. Shield changes nothing in it.")
    started = look_by_itself(cfg, last)
    if not every and not last:
        return CheckResult(CHECK_ID, "SKIP", severity, "The bulletins have not been looked at yet", ["The first look started by itself. The next scan shows what it found" if started else f'Press "{ACTION}" on this card'])
    on, drafts = [r for r in every if r.state == "on"], [r for r in every if r.state == "draft"]
    here = _inventory(config) if on else None
    hits, closed = _look(on, here) if on else ([], set())
    for kind in sorted(closed):
        could_not_look(f"{PARTS.get(kind, kind)}: not readable")
    if drafts:                                                    # one whose program was updated or removed is not asked about any more
        here_now, unread = _look(drafts, _inventory(config))
        drafts = [r for r in drafts if r.source == rules.OWN or r.kind in unread or r.id in {h.id for h, _w in here_now}]
    hits.sort(key=lambda h: not h[0].urgent)
    needed = research.needed() if hits else set()
    waiting = [h for h in hits if _nothing_to_do(h[0], needed)]
    hits = [h for h in hits if h not in waiting]
    names = ", ".join(r.name for r, _w in waiting)
    _open.update(hits=len(hits), drafts=len(drafts))
    more, commands = upgrade.advice([r for r, _w in hits], here)
    commands += upgrade.program_commands(hits)
    lines = [f"[{'!' if r.urgent else '~'}] {r.title} (found: {what}). {r.close} {more.get(r.id, '')}".rstrip() for r, what in hits]
    lines += [f"[{'!' if r.urgent else '~'}] New check waits for you: {r.title}" for r in sorted(drafts, key=lambda r: not r.urgent)]
    days = _days_ago(last["when"]) if last else None
    if cfg["remind_days"] and waiting and days is not None and days >= min(cfg["remind_days"], WAIT_DAYS):
        lines.append(f"[~] The bulletins were last looked at {days} days ago. There may be a fix for {names} now")
    elif cfg["remind_days"] and (days is None or days >= cfg["remind_days"]):
        lines.append(f"[~] The bulletins were last looked at {days} days ago" if last else "[~] The bulletins have not been looked at yet")
    missed = [f"Not looked at last time: {m}" for m in (last.get("missed") or [])[:SHOWN]] if last else []
    soon = _every(cfg) and _fresh(last)                       # Shield tries again by itself, and all of it was read a few days ago
    lines += [] if soon else [f"[~] {m}" for m in missed]
    notes = [f"{len(on)} check(s) from bulletins are on" + (f"; last look {last['when'][:16].replace('T', ' ')}" if last else "")]
    notes += [f"{m}. Shield tries again by itself" for m in missed] if soon else []
    notes += [f"Shield looks by itself every {_every(cfg)} day(s)" + ("; a look has just started in the background" if started else "")] if _every(cfg) else []
    notes += [f"no fix yet: {r.title} (found: {what}). {r.close}" for r, what in waiting]
    notes += [f"compared: {s}" for s in last.get("seen", [])] + [f"look at this yourself: {u}" for u in last.get("unsure", [])[:SHOWN]]
    urgent = sum(r.urgent for r, _w in hits)
    if hits:
        return CheckResult(CHECK_ID, "FAIL" if urgent else "WARN", severity, f"{len(hits)} published weakness(es) concern this PC" + (f", {urgent} used in attacks or malicious" if urgent else ""),
                           lines + notes, remediation="\n".join([*dict.fromkeys(" ".join(x for x in (r.close, more.get(r.id), *r.links[:1]) if x) for r, _w in hits), *commands]))
    if lines:
        return CheckResult(CHECK_ID, "WARN", severity, f"{len(drafts)} new check(s) from bulletins wait for you" if drafts else "The bulletins need another look", lines + notes,
                           remediation='Press "Check and accept" to look at the drafts.' if drafts else f'Press "{ACTION}".')
    if waiting:
        return CheckResult(CHECK_ID, "PASS", severity, f"Nothing to do now: {len(waiting)} known weakness(es) without a fix yet ({names})", notes)
    return CheckResult(CHECK_ID, "PASS", severity, f"No published weakness that is watched concerns this PC ({len(on)} check(s) on)", notes)


# ---- the buttons on the card

def review_label() -> str:
    return "Check and accept..." if _open["drafts"] else "Leave one out..." if _open["hits"] else ""


def action(config: dict, run_command=run_hidden) -> tuple:
    """(did it work, lines for the owner). Runs in its own process, so the window and the scan stay light."""
    try:
        done = run_command([sys.executable, "-B", "-m", "bulletins"], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace",
                           stdin=subprocess.DEVNULL, timeout=TIME_LIMIT)
    except subprocess.TimeoutExpired:
        return False, [f"It was stopped after {TIME_LIMIT // 60} minutes."]
    except OSError as exc:
        return False, [f"It could not be started ({type(exc).__name__})."]
    lines = [x.strip() for x in (done.stdout or "").splitlines() if x.strip()]
    if done.returncode or not lines:
        errors = [x.strip() for x in (done.stderr or "").splitlines() if x.strip()]
        return False, errors[-1:] or ["It ended without a message."]
    return True, [x for x in lines if not x.startswith("Looking at ")]


def _item(rule, found="") -> review.Item:
    facts = [("From", rule.source if rule.source != rules.OWN else "you"), ("Found", rule.found[:16].replace("T", " ")), ("Result", "FAIL when it applies" if rule.urgent else "WARN when it applies")]
    facts += [("On this PC", found)] if found else []
    text = [rule.title, "", "What to do: " + rule.close]
    text += ["", "Weaknesses: " + ", ".join(rule.ids)] if rule.ids else []
    text += ["", *rule.links] if rule.links else []
    return review.Item(rule.id, rule.title, tuple(facts), "\n".join(text), "every scan looks for it from now on.",
                       "" if rule.state == "draft" else "This weakness applies to this PC. Do what the text says; the card then clears by itself. Leave it out only if it is wrong for this PC, with a reason.",
                       "It is not looked for any more. It comes back only when a newer bulletin names something new.")


def review_items(config: dict) -> list:
    """The drafts, then the checks that apply now."""
    try:
        every = rules.Store().load()
    except rules.RuleError as exc:
        raise review.ReviewError(f"The checks cannot be read: {exc}") from None
    here = _inventory(config)
    drafts = [r for r in every if r.state == "draft" and (r.source == rules.OWN or not (found := _look([r], here)) or found[0] or found[1])]
    shown = [_item(r, dict((h.id, w) for h, w in _look([r], here)[0]).get(r.id, "")) for r in drafts]
    return shown + [_item(r, what) for r, what in _look([r for r in every if r.state == "on"], here)[0]]


def _set(item, state, reason) -> bool:
    from dataclasses import replace
    store = rules.Store()
    try:
        every = store.load()                                  # read again: a look may have ended meanwhile
        if not any(r.id == item.key and r.state != state for r in every):
            return False
        store.save([replace(r, state=state, reason=reason[:300]) if r.id == item.key else r for r in every])
        return True
    except rules.RuleError as exc:
        raise review.ReviewError(f"The checks were not changed: {exc}") from None


def review_accept(config: dict, item, reason: str) -> bool:
    return _set(item, "on", " ".join((reason or "").split()))


def review_refuse(config: dict, item, reason: str) -> bool:
    reason = " ".join((reason or "").split())
    if not reason:
        raise review.ReviewError("Type a reason first: a few words are enough.")
    return _set(item, "left out", reason)
