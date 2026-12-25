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
_asked: dict = {}                                                # what the questions were about: exactly that is signed


def _permits() -> Permits:
    return Permits()


def _where(hosts) -> str:
    return "any website (it names each one)" if ANY in hosts else ", ".join(hosts)


def run(config: dict) -> CheckResult:
    severity, permits = (config.get("checks", {}).get(CHECK_ID) or {}).get("severity", "MEDIUM"), _permits()
    try:
        found = permits.look()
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
    asks = [f"[~] {f.name} asks to explain: {_where(f.request['hosts'])}. It says why: {f.request['why']}" for f in found if f.request]
    asks += [f"[~] {f.name}: {f.problem}" for f in found if f.problem] + ([f"[~] {bad} note(s) are not genuine and were not counted"] if bad else [])
    if asks:
        waiting = sum(bool(f.request) for f in found)
        return CheckResult(CHECK_ID, "WARN", severity, f"{waiting} product(s) ask to be recognised" if waiting else "Something here is not as it should be", asks + lines,
                           remediation=f"{ACTION} asks you about each one. A product that you do not know: do not allow it, and find out what made its folder." if waiting else
                           "The product may be an older version, or something else writes in its folder.")
    return CheckResult(CHECK_ID, "PASS", severity, f"{sum(bool(f.permit) for f in found)} product(s) sign what they do", lines)


def action_choices(config: dict) -> list:
    """[(product, question)]: one yes for each. A permit that was changed is asked about again as well, with what the product asks for."""
    _asked.clear()
    try:
        _asked.update({f.name: f.request for f in _permits().look() if f.request})
    except (OSError, BookError):
        return []
    return [(name, f"{name} asks to be recognised.\n\nIt wants to explain its connections to: {_where(r['hosts'])}\nIt says why: {r['why'] or 'nothing'}\nIts folder: {r['folder']}\n\n"
             "Yes: Network Beaconing then shows such a connection as known and names the product, when Windows confirms that the program was started from that folder. It opens nothing, and a suspicious site is still reported.\n\nDo you know this product? "
             "After your answers Windows asks for your PIN, finger or face, once for all.") for name, r in _asked.items()]


def action(config: dict, chosen) -> tuple:
    try:
        signed = _permits().allow([_asked[name] for name in chosen if name in _asked])
    except (OSError, BookError) as exc:
        return False, [f"{exc if isinstance(exc, BookError) else type(exc).__name__}." + (" Make it on the card Own Signature first." if "no key yet" in str(exc) else "")]
    return True, [f"{signed.number}: {signed.text}."]
