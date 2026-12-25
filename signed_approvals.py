"""Your signature under the approvals that an AI tool wrote down in your name: "these are my words".

One signature covers all the lines you were shown. It holds the SHA-256 of each line, so a line that is changed later is not signed any more, and Shield says so.
A signature gives no program a permission: it is evidence (ai_evidence), like "I said this", only stronger.
"""
from __future__ import annotations

import json

import approvals
from own_signature.book import Book, BookError, digest

KIND, SIGNED, CHANGED = "approvals", "signed", "changed"


def book_of(log) -> Book:
    """The book that belongs to this approvals log: the folder next to it."""
    return Book(log.folder.parent / "signatures")


def digests(rows) -> dict:
    """{number: SHA-256 of the line as it was written down}, for every numbered approval. The first line with a number is the approval.
    The link to the line before it is left out: when another line is changed, this one is still what was signed."""
    return {r["id"]: digest(json.dumps({k: v for k, v in r.items() if k != "chain"}, sort_keys=True, ensure_ascii=False).encode("utf-8")) for r in reversed(rows)
            if r.get("lasts") == "limited" and r.get("decision") != "revoked" and r.get("id")}


def states(rows, book) -> tuple:
    """-> ({number: "signed" or "changed"}, [signed numbers that are gone from the log]). Nothing is signed when the book cannot be read or is not in order."""
    try:
        signed, now = book.things_for(KIND), digests(rows)
    except BookError:
        return {}, []
    return {n: SIGNED if now[n] == sha else CHANGED for n, sha in signed.items() if n in now}, sorted(set(signed) - set(now))


def spoken(numbers) -> str:
    """"A-0001 to A-0004, A-0007": short, for the text that is signed."""
    runs: list = []
    for n in sorted(numbers):
        if runs and int(n[2:]) == int(runs[-1][-1][2:]) + 1:
            runs[-1].append(n)
        else:
            runs.append([n])
    return ", ".join(r[0] if len(r) == 1 else f"{r[0]} to {r[-1]}" for r in runs)


def sign(log, book, shown: dict):
    """Sign exactly the lines that were shown: {number: SHA-256}. Those that were not answered yet are then confirmed as well. -> Signed. BookError when nothing was signed."""
    problem = log.problem()
    if problem:
        raise BookError(f"Nothing was signed: {problem}")
    now = digests(log.rows())
    if not shown or any(now.get(n) != sha for n, sha in shown.items()):
        raise BookError("Nothing was signed: the lines are not the ones you were shown any more. Look at them again")
    signed, _seconds = book.sign(KIND, f"These are my words, as they were written down: {spoken(shown)}.", things=shown)
    answers = approvals.reviews(log.rows())
    for n in sorted(shown):
        if answers.get(n) != "confirmed":
            log.review(n, "confirmed")
    return signed
