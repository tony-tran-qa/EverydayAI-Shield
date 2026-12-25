"""
Check: clipboard_exfil
Is there a key, a password, a card number or a social insurance number in the clipboard that you could paste into an AI tool by mistake?

WARN - something in the clipboard looks like one of these. Never FAIL: nothing has happened yet.
PASS - nothing like that, or the clipboard is empty.
SKIP - the PC is locked. Windows lets nobody read the clipboard then, and nobody can paste.
ERROR - the clipboard could not be read.

What was copied is not stored, and of a password, a card or an insurance number no part is shown. What to look for is in secret_shapes.py.
The clipboard is read again only when something new was copied since the last look.
"""
import desktop_state
import secret_shapes
from engine import CheckResult
from process_utils import run_hidden

CHECK_ID = "clipboard_exfil"
HELP = ("1. Copy any other text: that replaces it. With the clipboard history on (Windows key + V), delete it there too\n"
        "2. Do not paste it into Claude, ChatGPT or another AI chat\n"
        "3. If you did, make a new key or password and switch the old one off")

_last = {"copies": 0, "found": None}


def get_clipboard_text() -> str | None:
    """The text in the clipboard, None when it could not be read. PowerShell reads it: when the program that copied it hangs, only that call waits, and it is stopped after 20 seconds."""
    try:
        done = run_hidden(["powershell", "-NoProfile", "-NonInteractive", "-Command", "Get-Clipboard"], capture_output=True, text=True, errors="replace", timeout=20)
        return done.stdout.strip() if done.returncode == 0 else None
    except Exception:
        return None


def look(text: str, severity: str) -> CheckResult:
    if not text:
        return CheckResult(CHECK_ID, "PASS", severity, "Clipboard is empty")
    details = [f"Clipboard content length: {len(text)} chars"]
    found = [f"{kind} ({hint})" for kind, hint in secret_shapes.keys(text)] + secret_shapes.personal(text)
    if not found:
        return CheckResult(CHECK_ID, "PASS", severity, "Clipboard content shows no sensitive data patterns", details)
    return CheckResult(CHECK_ID, "WARN", severity, f"Sensitive data in clipboard — {len(found)} pattern(s) matched", details + [f"⚡ {f}" for f in found], remediation=HELP)


def run(config: dict) -> CheckResult:
    severity = config.get("checks", {}).get(CHECK_ID, {}).get("severity", "MEDIUM")
    copies = desktop_state.copies()
    if copies and copies == _last["copies"]:
        status, message, details, remediation = _last["found"]                       # nothing new was copied: what was found is still true
        return CheckResult(CHECK_ID, status, severity, message, list(details), remediation=remediation)
    text = None if desktop_state.locked() else get_clipboard_text()
    if text is None:
        if desktop_state.locked():
            return CheckResult(CHECK_ID, "SKIP", severity, "The PC is locked, so the clipboard was not checked. It is checked again after you sign in.")
        return CheckResult(CHECK_ID, "ERROR", severity, "The clipboard could not be read, so it was not checked", ["Windows gave no answer in time, or another program was holding the clipboard"],
                           remediation="Press Scan Now. An empty clipboard is not an error: that is a PASS.")
    result = look(text, severity)
    _last.update(copies=copies, found=(result.status, result.message, result.details, result.remediation))
    return result

