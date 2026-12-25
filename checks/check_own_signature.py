"""
Check: own_signature
Your own signature, made by Windows Hello: a way to say "I approved this" that no program can say for you. This check makes sure that it can still be trusted.

SKIP  - you have no key yet. The button makes one and tries it: Windows asks for your PIN, finger or face.
PASS  - every line in the book of signatures is what you signed, and Windows holds your key.
WARN  - Windows does not have your key any more (it is gone after the PIN was reset or Windows was installed again).
FAIL  - a line is not what you signed, or something was taken out. Nothing in the book counts until that is explained.
ERROR - the book could not be read, or Windows gave no answer.

It asks Windows for the public half of the key when the key is new and once a day. That never opens a window. Nothing leaves this PC.
What the signature is, what it does not prove, and where else it can be used: docs/OWN_SIGNATURE.md

Settings (config.json -> checks -> own_signature): enabled, severity (HIGH).
"""
from __future__ import annotations

import time

from engine import CheckResult
from own_signature.book import TOO_QUICK, Book, BookError, digest

CHECK_ID = "own_signature"
KIND, SHOWN, ASK_AGAIN = "try", 5, 24 * 3600
ACTION = "Make or try my signature"
ACTION_QUESTION = ("Windows will ask for your PIN, finger or face: twice the first time (to make the key, and to sign with it), after that once.\n\n"
                   "If you do not see the window of Windows, look for it on the taskbar.\n\nGive your PIN only when you pressed a button that says it will be asked. "
                   "The window of Windows does not say what is signed.")
TRY_TEXT = "A trial. It approves nothing."
_seen = {"key": "", "at": 0.0, "yours": True}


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
            return CheckResult(CHECK_ID, "SKIP", severity, "You have no signature of your own yet", ["The button makes a key in Windows Hello and tries it."])
        lines = [f"{s.number} {s.when[:16].replace('T', ' ')}: {s.text}" for s in reversed(signed[-SHOWN:])] + [f"{len(signed)} signature(s) in {book.folder}"]
        if wrong:
            return CheckResult(CHECK_ID, "FAIL", severity, f"{len(wrong)} line(s) in the book of signatures are not what you signed", [f"[!] {w}" for w in wrong[:SHOWN]] + lines,
                               remediation="Do not rely on a signature now. Did you or a program change the file? Put it back from a backup, or keep it aside under another name and start a new one.")
        if not _yours(book, keys[-1]):
            return CheckResult(CHECK_ID, "WARN", severity, "Windows does not have your key any more", ["[~] What you signed with it can still be checked."] + lines,
                               remediation="Did you set a new PIN, or install Windows again? Then press the button to make a new key. If not, look at who changed keys.json.")
    except BookError as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"Your signature could not be checked: {exc}", [])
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
    if seconds < TOO_QUICK:
        return False, lines + [f"But Windows signed in {seconds:.1f} seconds, too quick for a PIN. So it did not ask you, and the signature does not prove that it was you."]
    return True, lines + [f"Windows waited {seconds:.0f} seconds for you. Your signature works."]
