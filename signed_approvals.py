"""Your signature under the approvals that an AI tool wrote down in your name: "these are my words".

One signature covers all the lines you were shown. It holds the SHA-256 of each line, so a line that is changed later is not signed any more, and Shield says so.
A signature gives no program a permission: it is evidence (ai_evidence), like "I said this", only stronger.
"""
from __future__ import annotations

import json

import approvals
from ai_evidence import questions
from own_signature.book import Book, BookError, NotAsked
from own_signature.lines import Part, digest

KIND, SIGNED, CHANGED = "approvals", "signed", "changed"


def book_of(log) -> Book:
    """The book that belongs to this approvals log: the folder next to it."""
    return Book(log.folder.parent / "signatures")


def digests(rows) -> dict:
    """{number: SHA-256 of the line as it was written down}, for every numbered approval. The first line with a number is the approval.
    The link to the line before it is left out: when another line is changed, this one is still what was signed."""
    return {r["id"]: digest(json.dumps({k: v for k, v in r.items() if k != "chain"}, sort_keys=True, ensure_ascii=False).encode("utf-8")) for r in reversed(rows)
            if r.get("lasts") == "limited" and r.get("decision") != "revoked" and r.get("id")}


def states(rows, book, ask: bool = True) -> tuple:
    """-> ({number: "signed" or "changed"}, [signed numbers that are gone from the log]). Nothing is signed when the book cannot be read or is not in order.
    An approval that was asked for in Shield (ai_evidence/questions.py) is signed when it says what the signed question says, and not more. ask=False: NotAsked when Windows would have to be asked first."""
    try:
        signed, now = book.things_for(KIND, ask), digests(rows)
        answers = {i: (line.when, q) for line, p in book.parts_of(questions.KIND, ask) for i, q in p.data.items()} if any(r.get("question") for r in rows) else {}
    except NotAsked:
        raise
    except BookError:
        return {}, []
    out = {r["id"]: SIGNED if r["question"] in answers and questions.fits(r, answers[r["question"]][1], answers[r["question"]][0]) else CHANGED
           for r in reversed(rows) if r.get("question") and r.get("lasts") == "limited" and r.get("decision") == "approved" and r.get("id")}
    return {**out, **{n: SIGNED if now[n] == sha else CHANGED for n, sha in signed.items() if n in now}}, sorted(set(signed) - set(now))


def spoken(numbers) -> str:
    """"A-0001 to A-0004, A-0007": short, for the text that is signed."""
    runs: list = []
    for n in sorted(numbers):
        if runs and int(n[2:]) == int(runs[-1][-1][2:]) + 1:
            runs[-1].append(n)
        else:
            runs.append([n])
    return ", ".join(r[0] if len(r) == 1 else f"{r[0]} to {r[-1]}" for r in runs)


def part(log, shown: dict) -> Part:
    """What is signed for exactly the lines that were shown: {number: SHA-256}. BookError when they are not the same any more."""
    problem = log.problem()
    if problem:
        raise BookError(f"Nothing was signed: {problem}")
    now = digests(log.rows())
    if not shown or any(now.get(n) != sha for n, sha in shown.items()):
        raise BookError("Nothing was signed: the lines are not the ones you were shown any more. Look at them again")
    return Part(KIND, f"These are my words, as they were written down: {spoken(shown)}.", shown)


def confirm(log, numbers):
    """What is signed is confirmed as well, when it has no answer yet or another one."""
    answers = approvals.reviews(log.rows())
    for n in sorted(numbers):
        if answers.get(n) != "confirmed":
            log.review(n, "confirmed")


def sign(log, book, shown: dict):
    """Sign these lines, and nothing else. -> Signed. BookError when nothing was signed."""
    signed, _seconds = book.sign_together([part(log, shown)])
    confirm(log, shown)
    return signed
