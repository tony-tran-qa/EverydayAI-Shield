"""Make command text comparable before matching. Never executes anything.

Steps: decode the payload of -EncodedCommand and of [Convert]::FromBase64String(...) (one level, from the ORIGINAL text, because
base64 is case-sensitive), then lower-case, drop the characters used to break words up (^ ` quotes and zero-width characters), expand a short alias
list, collapse white space. The decoded text is appended, so a pattern can match what the command would really have run.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from functools import lru_cache

MAX_DECODED = 4000          # characters kept from one decoded payload
MAX_INPUT = 8000            # so much of a command is compared; a Record can hold more (records.TEXT_LIMITS)

# PowerShell aliases that hide a well-known cmdlet. Only names that are never ordinary program names are listed (not curl/wget).
ALIASES = {"iex": "invoke-expression", "iwr": "invoke-webrequest", "irm": "invoke-restmethod", "ri": "remove-item",
           "rm": "remove-item", "del": "remove-item", "erase": "remove-item", "rd": "remove-item", "rmdir": "remove-item",
           "gc": "get-content", "cat": "get-content", "type": "get-content", "sc": "set-content", "ac": "add-content",
           "gci": "get-childitem", "ls": "get-childitem", "dir": "get-childitem", "gp": "get-itemproperty",
           "sp": "set-itemproperty", "saps": "start-process", "start": "start-process", "icm": "invoke-command",
           "gwmi": "get-wmiobject", "gcim": "get-ciminstance", "sal": "set-alias"}
_ALIAS_RX = re.compile(r"(?<![\w\-.\\/])(" + "|".join(sorted(map(re.escape, ALIASES), key=len, reverse=True)) + r")(?![\w\-.\\/:])")
_ENC_RX = re.compile(r"(?i)(?:^|\s)-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{16,})")
_B64_RX = re.compile(r"(?i)frombase64string\(\s*['\"]([A-Za-z0-9+/=]{8,})['\"]\s*\)")
# characters used to break words up: ^ ` quotes, and invisible zero-width / byte-order characters
_BREAKERS = str.maketrans("", "", "^`'\"\u200b\u200c\u200d\u200e\u200f\u2060\ufeff")
_SPACE = re.compile(r"\s+")


@dataclass(frozen=True, slots=True)
class Normalized:
    text: str
    decoded: bool            # a base64 payload was decoded and appended


def _decode(blob: str) -> str:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except (binascii.Error, ValueError):
        return ""
    for codec in ("utf-16-le", "utf-8"):
        try:
            text = raw.decode(codec)
        except UnicodeDecodeError:
            continue
        if text and all(ch.isprintable() or ch in "\r\n\t" for ch in text[:200]):
            return text[:MAX_DECODED]
    return ""


@lru_cache(maxsize=4096)
def normalize(command: str) -> Normalized:
    original = command[:MAX_INPUT]
    payloads = [d for d in (_decode(m) for m in _ENC_RX.findall(original) + _B64_RX.findall(original)) if d]
    joined = original + (" " + " ".join(payloads) if payloads else "")
    text = _SPACE.sub(" ", joined.lower().translate(_BREAKERS)).strip()
    text = _ALIAS_RX.sub(lambda m: ALIASES[m.group(1)], text)
    return Normalized(text, bool(payloads))
