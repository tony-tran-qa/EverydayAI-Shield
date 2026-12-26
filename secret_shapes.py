"""What a key, a password or a card number looks like, in one place: the environment check and the clipboard check use the same list.

A new kind of key is one line in KEYS. Whoever uses this gets the kind and a hint to recognise it, never the value itself.
"""
from __future__ import annotations

import re

KEYS = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI API key", re.compile(r"sk-(?!ant-)(?:proj-)?[A-Za-z0-9_\-]{32,}")),
    ("GitHub token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}")),
    ("GitHub fine-grained token", re.compile(r"github_pat_[A-Za-z0-9_]{50,}")),
    ("npm token", re.compile(r"npm_[A-Za-z0-9]{36}")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}")),
]
PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")
PASSWORD = re.compile(r"(?:password|passwd|pwd)[\"']?\s*[=:]\s*[\"']?(?![\"'$%<{])\S{8,}", re.I)               # ${NAME} and <yours> are places for a password, not one
US_NUMBER = re.compile(r"(?<![\w-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])")                  # numbers that are never given out are left out
CANADIAN_NUMBER = re.compile(r"(?<![\w-])[1-79]\d{2}([- ])\d{3}\1\d{3}(?![\w-])")
CARD = re.compile(r"(?<![\w-])(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))(?:[ -]?\d){9,12}(?![\w-])")


def mask(value: str) -> str:
    """The first and last four letters of a long key, enough to recognise it. Of a short one, such as a password, that would be most of it: nothing is shown."""
    if len(value) < 20:
        return "***"
    return value[:4] + "..." + value[-4:]


def keys(text: str) -> list:
    """[(kind, hint)] of every key in the text."""
    return [(kind, mask(m[0])) for kind, shape in KEYS for m in shape.finditer(text or "")]


def adds_up(number: str) -> bool:
    """The last digit of a card number and of a Canadian social insurance number is a check digit (Luhn), so nine of ten other numbers are told apart from one."""
    digits = [int(c) for c in reversed(number) if c.isdigit()]
    total = sum(digits[::2]) + sum(sum(divmod(2 * d, 10)) for d in digits[1::2])
    return total > 0 and total % 10 == 0


def personal(text: str) -> list:
    """The kinds of other things that do not belong in a chat. Only the kind: a part of a password or of such a number already says too much."""
    text = text or ""
    found = [("Private key", PRIVATE_KEY.search(text)), ("Password", PASSWORD.search(text)), ("Social security number (US)", US_NUMBER.search(text)),
             ("Social insurance number (Canada)", any(adds_up(m[0]) for m in CANADIAN_NUMBER.finditer(text))), ("Card number", any(adds_up(m[0]) for m in CARD.finditer(text)))]
    return [kind for kind, there in found if there]
