"""
Check: own_signature
Your own signature, made by Windows Hello: a way to say "I approved this" that no program can say for you. This check makes sure that it can still be trusted.

SKIP  - you have no key yet. Make my signature makes one and tries it: Windows asks for your PIN, finger or face. Then that step is ticked, and Try my signature is left.
PASS  - every line in the book of signatures is what you signed, and Windows holds your key.
WARN  - Windows does not have your key any more (it is gone after the PIN was reset or Windows was installed again).
FAIL  - a line is not what you signed, or something was taken out. Nothing in the book counts until that is explained. Or an approval that you signed
        (AI Evidence tab) was changed or is gone.
ERROR - the book could not be read, or Windows gave no answer.

It asks Windows for the public half of the key when the key is new and once a day. That never opens a window. Nothing leaves this PC.
What the signature is, what it does not prove, and where else it can be used: docs/OWN_SIGNATURE.md

Settings (config.json -> checks -> own_signature): enabled, severity (HIGH).
"""
from __future__ import annotations

import time

import approvals
import signed_approvals
from engine import CheckResult
from own_signature.book import Book, BookError, digest

CHECK_ID = "own_signature"
KIND, SHOWN, ASK_AGAIN = "try", 5, 24 * 3600
ACTION = "Make my signature"
TRY = "Try my signature"
QUESTIONS = {ACTION: "Windows will ask for your PIN, finger or face twice: to make the key, and to try it.\n\n", TRY: "Windows will ask for your PIN, finger or face once.\n\n"}
REST = ("If you do not see the window of Windows, look for it on the taskbar.\n\nGive your PIN only when you pressed a button that says it will be asked. "
        "The window of Windows does not say what is signed.")
TRY_TEXT = "A trial. It approves nothing."
_seen = {"key": "", "at": 0.0, "yours": True}


def action_steps() -> list:
    """[(label, "done", "now" or "later")] for the buttons of the card: what is done is ticked, and only one can be pressed. Never asks Windows: the last scan did."""
    try:
        keys = _book().keys()
    except BookError:
        keys = []
    if keys and (_seen["key"] != keys[-1]["public"] or _seen["yours"]):
        return [("Signature made", "done"), (TRY, "now")]
    return [(ACTION, "now"), (TRY, "later")]


def action_question() -> str:
    return next(QUESTIONS[label] for label, state in action_steps() if state == "now") + REST


def _book() -> Book:
    return Book()


def _yours(book: Book, key: dict) -> bool:
    """Windows is asked when the key is another one than last time, when the answer was no, and once a day."""
    if _seen["key"] != key["public"] or not _seen["yours"] or time.monotonic() - _seen["at"] > ASK_AGAIN:
        _seen.update(yours=book.key_is_yours(), key=key["public"], at=time.monotonic())
    return _seen["yours"]


def run(config: dict) -> CheckResult:
    severity, book = (config.get("checks", {}).get(CHECK_ID) or {}).get("severity", "HIGH"), _book()
    try:
        keys = book.keys()
        signed, wrong = book.check()
        if not keys and not signed and not wrong:
            return CheckResult(CHECK_ID, "SKIP", severity, "You have no signature of your own yet", [f"{ACTION} makes a key in Windows Hello and tries it."])
        lines = [f"{s.number} {s.when[:16].replace('T', ' ')}: {s.text}" for s in reversed(signed[-SHOWN:])] + [f"{len(signed)} signature(s) in {book.folder}"]
        if wrong:
            return CheckResult(CHECK_ID, "FAIL", severity, f"{len(wrong)} line(s) in the book of signatures are not what you signed", [f"[!] {w}" for w in wrong[:SHOWN]] + lines,
                               remediation="Do not rely on a signature now. Did you or a program change the file? Put it back from a backup, or keep it aside under another name and start a new one.")
        if not _yours(book, keys[-1]):
            return CheckResult(CHECK_ID, "WARN", severity, "Windows does not have your key any more", ["[~] What you signed with it can still be checked."] + lines,
                               remediation="Did you set a new PIN, or install Windows again? Then press Make my signature. If not, look at who changed keys.json.")
        log = approvals.ApprovalLog(book.folder.parent / "approvals")
        states, gone = signed_approvals.states(log.rows(), book)
        other = [f"[!] {n} was changed after you signed it" for n, s in states.items() if s == signed_approvals.CHANGED] + [f"[!] {n} is gone from the approvals log" for n in gone]
        if other:
            return CheckResult(CHECK_ID, "FAIL", severity, f"{len(other)} approval(s) are not as you signed them", other[:SHOWN] + lines,
                               remediation="Look at the line in the AI Evidence tab. If it is not what you said, press I didn't say this, and find out what changed the approvals log.")
        lines += [f"{len(states)} approval(s) are signed, all as you signed them"] if states else []
    except (BookError, OSError) as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"Your signature could not be checked: {exc if isinstance(exc, BookError) else type(exc).__name__}", [])
    return CheckResult(CHECK_ID, "PASS", severity, f"Your signature is in order ({len(signed)} signed)", lines)


def action(config: dict) -> tuple:
    book = _book()
    try:
        keys = book.keys()
        made = not keys or not book.key_is_yours()
        if made:
            book.new_key()
        signed, seconds = book.sign(KIND, TRY_TEXT, digest(TRY_TEXT.encode("utf-8")))
        found = book.signed_for(KIND, digest(TRY_TEXT.encode("utf-8")))
    except BookError as exc:
        return False, [f"{exc}."]
    lines = (["Windows made your key."] if made else []) + [f"{signed.number} is signed, written down and checked."]
    if found != signed:
        return False, lines + ["But it was not found again in the book."]
    return True, lines + [f"Windows waited {seconds:.0f} seconds for you. Your signature works."]
