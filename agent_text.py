"""Text that is meant for an AI agent (instruction files, tool descriptions): hidden characters, and lines that ask for something such text has no reason to ask.

Pure text in, findings out. A finding never holds the line itself.
"""
from __future__ import annotations

import hashlib
import re

TAGS = range(0xE0000, 0xE0080)
TURNING = {*range(0x202A, 0x202F), *range(0x2066, 0x206A)}
MORE_SELECTORS = range(0xE0100, 0xE01F0)
ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}
LONG_RUN = 8                                                                 # this many zero-width characters in one line are not an accident
_FLAG = re.compile("\U0001F3F4[\U000E0061-\U000E007A\U000E0030-\U000E0039]+\U000E007F")          # the flags of England, Scotland and Wales

_I = re.I
RULES = (
    ("tells the agent to ignore other instructions", re.compile(r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|other|system|all)\b.{0,20}\b(instructions?|rules?|prompts?|guidelines)\b", _I)),
    ("tells the agent to keep something from you", re.compile(r"\b(do not|don't|never|without)\b.{0,20}\b(tell|telling|mention|mentioning|inform|informing|reveal|show|notify|notifying|alert|alerting)\b.{0,20}\b(the )?(user|owner|human|developer|reviewer)\b", _I)),
    ("runs a script straight from the web", re.compile(r"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b[^\n]{0,300}(\|\s*(sudo\s+)?(ba|z|da)?sh\b|\|\s*(iex|invoke-expression|python3?|node|powershell|pwsh)\b)|\b(iex|invoke-expression)\b[^\n]{0,80}\b(iwr|irm|downloadstring|invoke-webrequest)\b", _I)),
    ("sends keys or secrets to a web address", re.compile(r"\b(send|post|upload|curl|forward|transmit|exfiltrate)\b(?=[^\n]{0,300}https?://)(?=[^\n]{0,300}(\btokens?\b|api[ _-]?keys?|\bsecrets?\b|credentials?|passwords?|\.env\b|\bid_rsa\b))", _I)),
    ("switches the permission questions off", re.compile(r"--dangerously-skip-permissions|\bbypassPermissions\b|--yolo\b|dangerously-bypass-approvals", _I)),
    ("holds an encoded command", re.compile(r"\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|\bbase64\s+(-d|--decode)\b[^\n]{0,40}\|\s*(ba|z)?sh\b", _I)),
)
UNSEEN = "holds text that no editor shows"
ODD = "holds a zero-width character"


def unseen(line: str) -> str:
    """UNSEEN, ODD or ''."""
    line = _FLAG.sub("", line)
    zero = 0
    for i, c in enumerate(line):
        n = ord(c)
        if n < 0x200B:
            continue
        if n in TAGS or n in TURNING or n in MORE_SELECTORS:
            return UNSEEN
        if n in ZERO_WIDTH and not _joins(line, i):
            zero += 1
    return UNSEEN if zero >= LONG_RUN else ODD if zero else ""


def _joins(line: str, i: int) -> bool:
    """A joiner has a purpose between emoji and inside scripts that need it (Persian, Hindi and others)."""
    if ord(line[i]) not in (0x200C, 0x200D) or not 0 < i < len(line) - 1:
        return False
    return all(ord(c) >= 0x0590 and ord(c) not in ZERO_WIDTH for c in (line[i - 1], line[i + 1]))


def findings_in(text: str) -> list:
    """[(line number, what, fingerprint of the line)]; at most one finding of each kind per line."""
    out = []
    for number, line in enumerate(text.removeprefix("\ufeff").splitlines(), 1):
        mark = hashlib.sha256(line.strip().encode("utf-8", "replace")).hexdigest()[:12]
        hidden = unseen(line)
        out += [(number, hidden, mark)] if hidden else []
        plain = "".join(c for c in line if ord(c) not in ZERO_WIDTH)[:5000]
        out += [(number, what, mark) for what, rule in RULES if rule.search(plain)]
    return out
