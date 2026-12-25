"""
Check: product_notes
Sign-And-Recognize: a product of yours signs a note for what it does, so that another check does not have to guess. This check looks after the permits: which product you allowed what.

SKIP  - no product asks for it.
PASS  - every product is one that you allowed with your own signature, and its notes are genuine.
WARN  - a product asks to be recognised, or asks for more than before; or a note is not genuine and was not counted.
FAIL  - a permit is not the one that you signed. Nothing of that product counts until you look at it.
ERROR - the folder or the book of signatures could not be read.

A permit names the product and the websites it may explain. It opens nothing and allows no program anything: it only says that a connection is known. A site on the suspicious list is
reported all the same. Everything is in %USERPROFILE%\\EverydayAI\\products on this PC. How it works and what it does not prove: docs/SIGN_AND_RECOGNIZE.md

Settings (config.json -> checks -> product_notes): enabled, severity (MEDIUM).
"""
from __future__ import annotations

from engine import CheckResult
from own_signature.book import BookError
from products.permits import ANY, Permits

CHECK_ID = "product_notes"
ACTION = "Recognize a product..."
SIGNS, NO = "Products that may explain their connections", "no: "
_asked: dict = {}                                                # what the questions were about: exactly that is signed
_now: dict = {}                                                  # the permits that are being signed
_waits = {"n": 0}                                                # how many products asked at the last scan


def _permits() -> Permits:
    return Permits()


def _where(hosts) -> str:
    return "any website (it names each one)" if ANY in hosts else ", ".join(hosts)


def run(config: dict) -> CheckResult:
    severity, permits = (config.get("checks", {}).get(CHECK_ID) or {}).get("severity", "MEDIUM"), _permits()
    try:
        found = permits.look()
        _waits["n"] = sum(bool(f.request) for f in found)
        if not found:
            return CheckResult(CHECK_ID, "SKIP", severity, "No product of yours signs what it does yet", ["How a product can: docs/SIGN_AND_RECOGNIZE.md"])
        wrong = permits.book.check()[1]
        if wrong:
            return CheckResult(CHECK_ID, "ERROR", severity, "Your book of signatures is not in order, so no permit counts now", [wrong[0]], remediation="Look at the card Own Signature first.")
        notes, bad = permits.notes()
    except (OSError, BookError) as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"The permits could not be read: {exc if isinstance(exc, BookError) else type(exc).__name__}", [])
    lines = [f"{f.name} (in {f.permit['folder']}) may explain: {_where(f.permit['hosts'])}. {sum(n.product == f.name for n in notes)} note(s) in the last hour" for f in found if f.permit]
    lines += [f"{permits.unreadable} line(s) in the notes are only a scrap of one and explain nothing (two were written at the same moment, or one was cut off)"] if permits.unreadable else []
    changed = [f"[!] {f.name}: its permit is not the one that you signed" for f in found if f.changed]
    if changed:
        return CheckResult(CHECK_ID, "FAIL", severity, f"{len(changed)} permit(s) are not as you signed them", changed + lines,
                           remediation=f"Did you change permit.json? If not, find out what did. {ACTION} makes a new permit and asks for your PIN.")
    lines += [f"{f.name}: you said no to what it asks for" for f in found if f.refused]
    asks = [f"[~] {f.name} asks to explain: {_where(f.request['hosts'])}. It says why: {f.request['why']}" for f in found if f.request]
    asks += [f"[~] {f.name}: {f.problem}" for f in found if f.problem] + ([f"[~] {bad} note(s) are not genuine and were not counted"] if bad else [])
    if asks:
        asking = _waits["n"]
        return CheckResult(CHECK_ID, "WARN", severity, f"{asking} product(s) ask to be recognised" if asking else "Something here is not as it should be", asks + lines,
                           remediation=f"{ACTION} shows each one. A product that you do not know: do not sign it, and find out what made its folder." if asking else
                           "The product may be an older version, or something else writes in its folder.")
    return CheckResult(CHECK_ID, "PASS", severity, f"{sum(bool(f.permit) for f in found)} product(s) sign what they do", lines)


# ---- you allow a product once (to_sign.py)

def waiting() -> int:
    return _waits["n"]


def sign_choices(config: dict) -> list:
    """[(product, text)]. A permit that was changed is asked about again as well, with what the product asks for."""
    _asked.clear()
    _asked.update({f.name: f.request for f in _permits().look() if f.request})
    return [(name, f"{name} asks to be recognised.\n\nIt wants to explain its connections to: {_where(r['hosts'])}\nIt says why: {r['why'] or 'nothing'}\nIts folder: {r['folder']}\n\n"
             "Yes: Network Beaconing then shows such a connection as known and names the product, when Windows confirms that the program was started from that folder. It opens nothing, and a suspicious site is still reported.\n\nDo you know this product?") for name, r in _asked.items()]


def part(config: dict, names):
    _now["permits"] = _permits()
    return _now["permits"].part([_asked[name] for name in names if name in _asked])


def signed(config: dict, names, line) -> list:
    _now.pop("permits").answered()
    return []


def refuse(config: dict, name: str) -> str:
    _permits().refuse(name)
    return f"{name}: you are not asked about this again. Its connections are judged like those of any other program. When it asks for something else, you are asked."


def in_force(config: dict) -> list:
    found = _permits().look()
    return [(f.name, f"{f.name} may explain its connections to: {_where(f.permit['hosts'])}\nIts folder: {f.permit['folder']}\n\nWhen you take it back, its connections are judged like those of any other program.") for f in found if f.permit] \
        + [(NO + f.name, f"You said no to {f.name}.\n\nWhen you take that back, it is asked about again.") for f in found if f.refused]


def take_back(config: dict, key: str) -> str:
    if key.startswith(NO):
        _permits().ask_again(key.removeprefix(NO))
        return f"{key.removeprefix(NO)}: the next scan asks you again."
    return f"{key}: it is not recognised any more." if _permits().take_back(key) else "There was nothing to take back."
