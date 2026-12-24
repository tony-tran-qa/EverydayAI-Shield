"""Check and accept: findings that the owner looks at one by one and, when they are his, accepts with a reason. Pure logic, no window code.

Two checks use it. ai_sanity: a command that matched a signature is accepted by its hash in the allowlist that EverydayAI-Handler uses as well.
ai_activity_chain: a break in the log's chain is accepted in the log's own heads file. The day files of the log are never changed.

A check module offers it with two functions: review_items(config) -> [Item] and review_accept(config, item, reason).
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path

import logchain
from ai_sanity.allowlist import ID_RX, SHA1_RX, Allowlist

STATE_SOURCES = ("mcpstate", "chromestate")           # rows that say what is switched on or off; every one has the same text
TOGETHER = "This finding is about several lines together, not about one command, so there is nothing to accept. It leaves the card when the lines are older than the days the check reads."
STATE = "This is a change of state, not a command, so there is nothing to accept. Ask yourself whether you made the change. It leaves the card when it is older than the days the check reads."
GONE = "The stored line could not be found any more. Press Scan Now and open this window again."
HEADER = ("# AI Activity sanity check: accepted findings (local, not in git).\n"
          "# <signature> | <command sha1 or a script/file name> | <parent program, or -> | <reason> | <date>\n")


class ReviewError(Exception):
    """Something could not be shown or written; the text is for the owner."""


@dataclass(frozen=True)
class Item:
    key: str                                 # what an acceptance is tied to
    title: str
    facts: tuple                             # (label, text)
    text: str                                # the command, or what is wrong
    effect: str = ""                         # what accepting does
    why_not: str = ""                        # set when it cannot be accepted
    refuse: str = ""                         # what refusing does; empty when it is not offered


# ---- commands that matched a signature

def stored_rows(folder, refs) -> dict:
    """{(file, line): the stored row}, only when it is still the row the finding points at."""
    wanted: dict = {}
    for ref in refs:
        wanted.setdefault(ref["file"], {})[ref["line"]] = ref["record_id"]
    out = {}
    for name, lines in wanted.items():
        if Path(name).name != name:
            continue
        try:
            with open(Path(folder) / name, encoding="utf-8-sig") as fh:
                for number, raw in enumerate(fh, 1):
                    if number in lines:
                        row = json.loads(raw)
                        if isinstance(row, dict) and row.get("record_id") == lines[number]:
                            out[name, number] = row
                    if number >= max(lines):
                        break
        except (OSError, ValueError):
            continue
    return out


def command_items(groups, folder, signatures) -> list:
    """One item per command, however often it was logged. `groups`: [{"finding", "count", "newest"}], as the card shows them."""
    refs = [g["finding"].refs[0] for g in groups if g["finding"].refs]
    rows, by_id, items = stored_rows(folder, refs), {s.id: s for s in signatures}, []
    for g in groups:
        f = g["finding"]
        ref = f.refs[0] if f.refs else {}
        row, sig = rows.get((ref.get("file"), ref.get("line"))), by_id.get(f.signature_id)
        sha = str((row or {}).get("command_sha1") or "").lower()
        why = (GONE if row is None else STATE if row.get("source") in STATE_SOURCES
               else TOGETHER if len(f.refs) != 1 or getattr(sig, "rule_type", "") in ("silence", "sequence", "threshold") or not SHA1_RX.match(sha) else "")
        facts = [("Rule", f"{f.signature_id}, severity {f.severity}"), ("When", str(g["newest"])[:19].replace("T", " ") + (f", logged {g['count']} times" if g["count"] > 1 else ""))]
        if row:
            facts.append(("Started by", " | ".join(str(row[k])[:300] for k in ("actor", "tool_type", "parent") if row.get(k)) or "not known"))
        if getattr(sig, "false_positives", ""):
            facts.append(("Often harmless", str(sig.false_positives)))
        items.append(Item(f"{f.signature_id}|{sha}" if not why else f"{f.signature_id}|{ref.get('record_id', '')}", f.title, tuple(facts),
                          str(row.get("command") or "") if row else "",
                          f"{f.signature_id} will not report this exact command again. Any other command is still reported.", why))
    return items


def allowance(item: Item, reason: str, today: date | None = None) -> str:
    """The allowlist line. Raises ReviewError when it cannot be written safely."""
    reason = " ".join((reason or "").split())
    signature, _, sha = item.key.partition("|")
    if item.why_not:
        raise ReviewError(item.why_not)
    if not reason:
        raise ReviewError("Type a reason first: a few words are enough.")
    if " | " in reason:
        raise ReviewError("The reason must not contain a | between spaces.")
    if not ID_RX.match(signature) or not SHA1_RX.match(sha):
        raise ReviewError("This finding has no command to accept.")
    line = f"{signature} | {sha} | - | {reason[:300]} | {(today or date.today()).isoformat()}"
    parsed = Allowlist.parse(line)
    if parsed.problems or len(parsed.entries) != 1:
        raise ReviewError("; ".join(parsed.problems) or "The line could not be written safely.")
    return line


def accept_command(path, item: Item, reason: str, today: date | None = None) -> bool:
    """Add one line to the allowlist. False when this command is accepted already: it is not written twice."""
    line, path = allowance(item, reason, today), Path(path)
    signature, _, sha = item.key.partition("|")
    try:
        old = path.read_text(encoding="utf-8") if path.exists() else ""
        if any(e.signature_id == signature and e.what.lower() == sha and not e.parent for e in Allowlist.parse(old).entries):
            return False
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(("" if old else HEADER) + ("\n" if old and not old.endswith("\n") else "") + line + "\n")
    except (OSError, UnicodeDecodeError) as exc:
        raise ReviewError(f"The accepted list could not be written ({type(exc).__name__}).") from exc
    return True


# ---- breaks in the log's chain

def break_items(report: dict) -> list:
    """One item per break the check shows, and one per day file that is gone."""
    effect = "This break is remembered as known. The log itself is not changed, and any other change is still reported."
    items = [Item(f"break|{name}|{b['id']}", f"{name}: {b['text']}", (("File", name), ("Line", str(b["row"])), ("Kind", b["kind"])),
                  "Something changed this line after it was written. Did you or a tool of yours edit, clean up or restore the log?", effect)
             for name, res in sorted(report["files"].items()) for b in res["breaks"]]
    return items + [Item(f"missing|{name}", f"{name}: the day file is gone", (("File", name), ("Kind", "missing")),
                         "The log remembers this file, but it is not in the folder any more. Did you delete or move it?",
                         "The file is no longer expected. If it comes back, it is checked again.") for name in report["missing"]]


def accept_break(folder, item: Item, reason: str) -> bool:
    if not (reason or "").strip():
        raise ReviewError("Type a reason first: a few words are enough.")
    kind, _, rest = item.key.partition("|")
    try:
        heads = logchain.load_heads(folder)
        if heads["damaged"]:                                   # writing now would replace the damaged file and lose what it still holds
            raise ReviewError("The log's heads file is damaged. Start EverydayAI-Handler once: it repairs it.")
        if kind == "missing":
            if rest not in heads["files"] or (Path(folder) / rest).exists():
                return False
            logchain.forget(heads, [rest])
            logchain.save_heads(folder, heads)
            return True
        name, _, ident = rest.partition("|")
        if kind != "break" or Path(name).name != name:
            raise ReviewError("This is not a break in the log.")
        return logchain.accept(folder, [Path(folder) / name], {ident}) > 0
    except OSError as exc:
        raise ReviewError(f"The log's heads file could not be written ({type(exc).__name__}).") from exc
