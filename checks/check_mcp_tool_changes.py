"""
Check: mcp_tool_changes
An MCP server tells your AI which tools it has and how to use them, and the AI follows these descriptions. A server can change them after you approved
it, under the same name and version. This check compares what each server showed last with what you accepted.

Shield asks a server only when you press "Ask the servers" on the card and say Yes for that server: it starts the server the way your AI tool does, asks
for the list, and ends it. No tool is used. A scan starts nothing and reads one local file.

FAIL - a new or changed text asks for something a description has no reason to ask: ignore other instructions, keep something from you, read a file with
       keys, hidden characters.
WARN - a tool is new, changed or gone since you accepted the list; a first list waits for you; the server's program was changed in the settings since it
       was asked; or it gave no list.
PASS - every list is as you accepted it. SKIP - no server was asked yet. ERROR - the file with the lists cannot be read.

Settings (config.json -> checks -> mcp_tool_changes): enabled, severity (HIGH).
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import approvals
import review
from engine import CheckResult
from mcp_tools import pins, servers
from process_utils import run_hidden

CHECK_ID = "mcp_tool_changes"
ROOT = Path(__file__).resolve().parent.parent
ACTION = "Ask the servers"
TIME_LIMIT = 1200
SHOWN = 40
WORDS = {"ask": "Read what the tool tells your AI. If you did not expect the change, do not accept it, and switch the server off until you know why.", "accept": "Accept",
         "reason": "Note (optional):"}
_open = {"changes": 0}                                                     # what the last scan found that can be accepted
KINDS = {"new": "a new tool", "changed": "changed", "removed": "gone"}


def _title(c) -> str:
    return f"{c.server}: first list of tools" if c.kind == "first" else f"{c.server}: {c.tool} is {KINDS[c.kind]}"


def run(config: dict) -> CheckResult:
    severity = (config.get("checks", {}).get(CHECK_ID) or {}).get("severity", "HIGH")
    try:
        known = pins.Store().load()
    except pins.PinError as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"The accepted tools cannot be used: {exc}", remediation=f"Look at {pins.Store().path}. Shield changes nothing in it.")
    if not known:
        return CheckResult(CHECK_ID, "SKIP", severity, "No MCP server was asked for its tools yet", [f'Press "{ACTION}" on this card'])
    here = {s.key: s for s in servers.find(config)}
    lines, notes, bad = [], [], 0
    _open["changes"] = 0
    for key, k in sorted(known.items()):
        if key not in here:
            notes.append(f"{key}: not set up any more")
            continue
        for c in pins.changes(key, k):
            bad += bool(c.warnings)
            _open["changes"] += 1
            lines.append(f"[{'!' if c.warnings else '~'}] {_title(c)}" + (f" ({', '.join(pins.differences(c.old, c.new))})" if c.kind == "changed" else "")
                         + (f". It {'; '.join(c.warnings[:4])}" if c.warnings else ""))
        if k.problem:
            lines.append(f"[~] {key}: no list when it was asked: {k.problem}")
        if k.asked and not here[key].problem and here[key].mark != k.mark:
            lines.append(f"[~] {key}: its program was changed in the settings since it was asked. Ask it again")
        if k.asked:
            notes.append(f"{key}: {len(k.seen)} tools, asked {k.asked[:16].replace('T', ' ')}")
    new = {key: s for key, s in here.items() if key not in known}
    notes += [f"{key}: {s.problem}" if s.problem == servers.SWITCHED_OFF else f"{key}: Shield can never check this one: {s.problem}" if s.never
              else f"{key}: not checked: {s.problem}" if s.problem else f'{key}: not checked yet. Press "{ACTION}"' for key, s in new.items()]
    lines = sorted(lines)[:SHOWN] + ([f"... and {len(lines) - SHOWN} more"] if len(lines) > SHOWN else [])       # "[!" sorts before "[~"
    if not lines:
        unseen = sum(s.problem != servers.SWITCHED_OFF and not s.never for s in new.values())
        return CheckResult(CHECK_ID, "PASS", severity, f"The tools of {sum(bool(k.asked) for k in known.values())} MCP server(s) are as you accepted them"
                           + (f". NOT CHECKED: {unseen} more, see the details" if unseen else ""), notes)
    return CheckResult(CHECK_ID, "FAIL" if bad else "WARN", severity, f"{len(lines)} thing(s) to look at in the tools of your MCP servers" + (f", {bad} with a suspicious text" if bad else ""),
                       lines + notes, remediation='Press "Check and accept" to see the old and the new text. If you did not expect a change, switch the server off in your AI tool first.')


# ---- the buttons on the card

def action_choices(config: dict) -> list:
    """[(server, question)]: one yes for each server."""
    return [(s.key, f"May Shield start this MCP server, ask for its list of tools, and end it?\n\n{s.key}\n{s.shown}"[:700]
             + "\n\nIt is the program your AI tool starts as well. No tool is used.") for s in servers.find(config) if not s.problem]


def action(config: dict, chosen, run_command=run_hidden, log=None) -> tuple:
    log = log or approvals.ApprovalLog()
    try:
        for key in chosen:                                      # the owner's yes, before anything is started. No record, no start
            log.record("EverydayAI-Shield", f"start_mcp_server:{key}"[:200], "approved", source="Dashboard", scope="Start it once, ask for its list of tools, and end it", lasts="session")
        done = run_command([sys.executable, "-B", "-m", "mcp_tools", "ask", *chosen], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace",
                           stdin=subprocess.DEVNULL, timeout=TIME_LIMIT)
    except subprocess.TimeoutExpired:
        return False, [f"It was stopped after {TIME_LIMIT // 60} minutes."]
    except (OSError, RuntimeError, ValueError) as exc:
        return False, [f"It was not started ({type(exc).__name__})."]
    lines = [x.strip() for x in (done.stdout or "").splitlines() if x.strip() and not x.startswith("Looking at ")]
    if done.returncode or not lines:
        return False, [x.strip() for x in (done.stderr or "").splitlines() if x.strip()][-1:] or ["It ended without a message."]
    return True, lines


def _item(c, k) -> review.Item:
    facts = [("Server", c.server)] + ([("Tool", c.tool)] if c.tool else [("Tools", str(len(k.seen)))]) + ([("Look out", "it " + "; it ".join(c.warnings))] if c.warnings else [])
    if c.kind == "first":
        text = "\n\n".join(k.seen[t] for t in sorted(k.seen))
    elif c.kind == "changed":
        facts.append(("Changed", ", ".join(pins.differences(c.old, c.new))))
        text = f"NOW\n{c.new}\n\nACCEPTED BEFORE\n{c.old}"
    else:
        text = c.new or f"ACCEPTED BEFORE\n{c.old}"
    return review.Item("|".join((c.kind, c.server, c.tool)), _title(c), tuple(facts), text, "Shield warns when it is not like this any more.")


def _changes(known, config) -> list:
    here = {s.key for s in servers.find(config)}
    found = [c for key, k in sorted(known.items()) if key in here for c in pins.changes(key, k)]
    return sorted(found, key=lambda c: not c.warnings)                    # the suspicious ones first


_shown: dict = {}                                                          # what the window showed: exactly that is accepted, not something newer


def review_label() -> str:
    return "Check and accept..." if _open["changes"] else ""


def review_items(config: dict) -> list:
    try:
        known = pins.Store().load()
    except pins.PinError as exc:
        raise review.ReviewError(f"The lists cannot be read: {exc}") from None
    items = [(_item(c, known[c.server]), c, dict(known[c.server].seen)) for c in _changes(known, config)]
    _shown.clear()
    _shown.update({i.key: (c, seen) for i, c, seen in items})
    return [i for i, _c, _s in items]


def review_accept(config: dict, item, reason: str) -> bool:
    if item.key not in _shown:
        raise review.ReviewError("This was not shown. Close this window and open it again.")
    c, seen = _shown[item.key]
    store = pins.Store()
    try:
        known = store.load()
        if (c.kind == "first" and known.get(c.server) and known[c.server].seen != seen) or not pins.accept(known, c):
            raise review.ReviewError("The server has shown something else since. Close this window and open it again.")
        store.save(known)
        return True
    except pins.PinError as exc:
        raise review.ReviewError(f"Nothing was changed: {exc}") from None
