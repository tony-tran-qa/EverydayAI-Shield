"""
Check: own_signature
Your own signature, made by Windows Hello: a way to say "I approved this" that no program can say for you. This check makes sure that it can still be trusted.

SKIP  - you have no key yet. Make my signature makes one and tries it: Windows asks for your PIN, finger or face. Then that step is ticked, and Try my signature is left.
PASS  - every line in the book of signatures is yours, none is missing, and Windows holds your key.
WARN  - Windows does not have your key any more (it is gone after the PIN was reset or Windows was installed again). What you signed does not count until you make a new one.
FAIL  - a line is not what you signed, or was signed with another key, or one is missing. Nothing in the book counts until you put it in order. Or an approval that you
        signed (AI Evidence tab) was changed or is gone.
ERROR - the book could not be read, or Windows gave no answer.

It asks Windows for the public half of the key when Shield starts and once a day. That never opens a window. For each signature it keeps one short line in Windows' own Application log
(Event Viewer, source EverydayAI-Shield: a number, a time and the signature, nothing of what you signed), so that a missing signature is noticed. Nothing leaves this PC.
What the signature is, what it does not prove, and where else it can be used: docs/OWN_SIGNATURE.md

Settings (config.json -> checks -> own_signature): enabled, severity (HIGH).
"""
from __future__ import annotations

from datetime import datetime

import approvals
import evidence_view
import signed_approvals
from engine import CheckResult
from own_signature.book import Book, BookError, digest
from process_utils import could_not_look

CHECK_ID = "own_signature"
KIND, SHOWN = "try", 5
ACTION = "Make my signature"
TRY, MEND = "Try my signature", "Put my signatures in order"
NONE, GONE, WRONG, FINE = "none", "gone", "wrong", "fine"
STEPS = {NONE: [(ACTION, "now"), (TRY, "later")], GONE: [(ACTION, "now"), (TRY, "later")], WRONG: [(MEND, "now")], FINE: [("Signature made", "done"), (TRY, "now")]}
REST = ("If you do not see the window of Windows, look for it on the taskbar.\n\nGive your PIN only when you pressed a button that says it will be asked. "
        "The window of Windows does not say what is signed.")
TRY_TEXT = "A trial. It approves nothing."
SIGNS = "Your words, as an AI tool wrote them down"
_last = {"state": "", "lines": [], "waits": 0}         # what the last scan found: the buttons and their question never ask Windows
_shown: dict = {}                                     # {number: evidence_view.Entry}: what was shown; exactly that is signed


def _state() -> str:
    if _last["state"]:
        return _last["state"]
    try:
        return FINE if _book().keys() else NONE
    except BookError:
        return NONE


def action_steps() -> list:
    """[(label, "done", "now" or "later")] for the buttons of the card: what is done is ticked, and only one can be pressed."""
    return STEPS[_state()]


def action_question() -> str:
    state, lines = _state(), "\n".join(_last["lines"])
    if state == WRONG:
        return (f"Something in your book of signatures is not yours or is missing:\n\n{lines}\n\nYour lines that are right stay. The others do not count any more, and Shield asks you again about what they were for. "
                f"The book as it is now is kept under another name.\n\nDid you change these files yourself, or put back an older copy? If not, look first at what did it.\n\nWindows will ask for your PIN, finger or face once.\n\n{REST}")
    again = f"With the new one you say that what you signed before is still yours. The newest of it:\n\n{lines}\n\nIs one of these not from you? Then press Cancel.\n\n" if state == GONE else ""
    return again + f"Windows will ask for your PIN, finger or face {'once' if state == FINE else 'twice: to make the key, and to try it'}.\n\n{REST}"


def _book() -> Book:
    return Book()


def _log(book) -> approvals.ApprovalLog:
    return approvals.ApprovalLog(book.folder.parent / "approvals")


def _unanswered(log, book) -> list:
    """[evidence_view.Entry]: the approvals that nobody answered yet."""
    rows = [] if log.problem() else log.rows()
    return [e for e in evidence_view.entries(rows, datetime.now().astimezone(), signed_approvals.states(rows, book)[0], evidence_view.used()) if not e.review]


def _lines(signed) -> list:
    return [f"{s.number} {s.when[:16].replace('T', ' ')}: {s.text}" for s in reversed(signed[-SHOWN:])]


def run(config: dict) -> CheckResult:
    severity, book = (config.get("checks", {}).get(CHECK_ID) or {}).get("severity", "HIGH"), _book()

    def told(state, status, message, details, remediation=""):
        _last.update(state=state, lines=details[:SHOWN])
        return CheckResult(CHECK_ID, status, severity, message, details, remediation=remediation)
    try:
        keys, look = book.keys(), book.look()
        if look.wrong:
            return told(WRONG, "FAIL", f"{len(look.wrong)} thing(s) in your book of signatures are not as you left them", [f"[!] {w}" for w in look.wrong[:SHOWN]] + _lines(look.signed),
                        f"Nothing that you signed counts now. Did you or a program change the files in {book.folder}? If you have a newer copy, put it back. If not, press {MEND}.")
        if not keys:
            return told(NONE, "SKIP", "You have no signature of your own yet", [f"{ACTION} makes a key in Windows Hello and tries it."])
        if look.waiting or not book.key_is_yours():
            return told(GONE, "WARN", "Windows does not have your key any more", _lines(look.waiting) + ["What you signed with it does not count until you make a new one. Then all of it counts again."],
                        "Did you set a new PIN, or install Windows again? Then press Make my signature. If not, look at who changed keys.json.")
        lines = _lines(look.signed) + [f"{len(look.signed)} signature(s) in {book.folder}"]
        if book.windows.silent:
            could_not_look("whether Windows still holds your key: it gave no answer today")
        if not book.keep_marks() or book.windows.unread:
            could_not_look("whether a signature is missing: Windows' own log could not be read or written")
        log = _log(book)
        _last["waits"] = len(_unanswered(log, book))
        states, gone = signed_approvals.states(log.rows(), book)
        other = [f"[!] {n} was changed after you signed it" for n, s in states.items() if s == signed_approvals.CHANGED] + [f"[!] {n} is gone from the approvals log" for n in gone]
        if other:
            return told(FINE, "FAIL", f"{len(other)} approval(s) are not as you signed them", other[:SHOWN] + lines,
                        "Look at the line in the AI Evidence tab. If it is not what you said, press I didn't say this, and find out what changed the approvals log.")
        lines += [f"{len(states)} approval(s) are signed, all as you signed them"] if states else []
    except (BookError, OSError) as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"Your signature could not be checked: {exc if isinstance(exc, BookError) else type(exc).__name__}", [])
    return told(FINE, "PASS", f"Your signature is in order ({len(look.signed)} signed)", lines)


def action(config: dict) -> tuple:
    book = _book()
    try:
        look, made = book.look(), False
        if look.wrong:
            signed, _seconds, stay = book.mend()
            _last.update(state="")
            return True, [f"{signed.number}: your book of signatures is in order again. {stay} line(s) stayed.", "The next scan asks you again about what does not count any more."]
        if not book.keys() or not book.key_is_yours():
            book.new_key()
            made = True
        signed, seconds = book.sign(KIND, TRY_TEXT + (f" What I signed before, up to {look.waiting[-1].number}, is still mine." if look.waiting else ""), digest(TRY_TEXT.encode("utf-8")), again=True)
        found = book.signed_for(KIND, digest(TRY_TEXT.encode("utf-8")))
    except BookError as exc:
        return False, [f"{exc}."]
    _last.update(state="")
    lines = (["Windows made your key."] if made else []) + [f"{signed.number} is signed, written down and checked."]
    if found != signed:
        return False, lines + ["But it was not found again in the book."]
    return True, lines + [f"Windows waited {seconds:.0f} seconds for you. Your signature works."]


# ---- your words (to_sign.py)

def waiting() -> int:
    return _last["waits"]


def sign_choices(config: dict) -> list:
    """[(number, text)]"""
    _shown.clear()
    book = _book()
    _shown.update({e.number: e for e in _unanswered(_log(book), book)})
    return [(e.number, f"{e.number}, {e.given}: \u201c{e.words}\u201d\n\nCovers: {e.covers}\nFor: {e.scope}\nWritten down by: {e.author}\nNow: {e.state}\n\n{e.use.text}\n\n"
             "Did you say this? It is evidence and gives no permission. If you did not, do not sign it: press I didn't say this in the AI Evidence tab.") for e in _shown.values()]


def confirms(number: str) -> bool:
    """A line that was used as it says, or not at all."""
    return not _shown[number].use.differs


def part(config: dict, numbers):
    return signed_approvals.part(_log(_book()), {n: _shown[n].digest for n in numbers if n in _shown})


def signed(config: dict, numbers, line) -> list:
    signed_approvals.confirm(_log(_book()), numbers)
    return []
