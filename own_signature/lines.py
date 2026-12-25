"""One line of the book of signatures, by itself: its form, and whether it is what was signed. Whose key it is, and whether a line is missing, is not known here (book.py)."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field

from own_signature.rsa_check import is_signed

HEAD = b"EverydayAI own signature 1\n"                 # in front of every text, so that a signature made for something else can never pass for one of these
SHA = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Part:
    """What a signature says about one kind of thing."""
    kind: str
    text: str
    things: dict = field(default_factory=dict)         # {name: SHA-256}
    data: dict = field(default_factory=dict)           # {name: the thing itself}, for what is kept nowhere else


@dataclass(frozen=True)
class Signed:
    """One line whose signature was checked."""
    number: str
    when: str
    kind: str
    text: str
    subject: str
    key: str
    things: dict = field(default_factory=dict)         # {name: SHA-256} when it is about many of one kind
    parts: tuple = field(default=())                   # (Part, ...): one, or several of different kinds
    sha: str = field(default="")                       # SHA-256 of exactly what was signed: its name in Windows' log
    signature: str = field(default="")
    void: tuple = field(default=())                    # what is missing and does not count any more, because you said so (mend)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_of(files: dict) -> str:
    """One SHA-256 for many files: {path: SHA-256 of its content}. One signature is then enough for all of them, and every single one still counts."""
    return digest(json.dumps(sorted(files.items()), ensure_ascii=False).encode("utf-8"))


def plain(data) -> bytes:
    """Data as bytes that are always the same for the same data: what is signed for a thing that is no file."""
    return json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")


def read(n: int, line: bytes, keys: dict, before: str):
    """One line of the book, by itself: a Signed, or what is wrong with it."""
    try:
        row = json.loads(line)
        said = json.loads(row["said"])
        if said["key"] not in keys or not is_signed(keys[said["key"]]["public"], HEAD + row["said"].encode("utf-8"), row["signature"]):
            return f"line {n} is not what you signed"
        if said["before"] != before or said["number"] != f"S-{n:04}":
            return f"line {n} ({said['number']}) does not follow the line before it: something was taken out or moved"
        if (said.get("things") and said["subject"] != digest_of(said["things"])) or (said.get("parts") and said["subject"] != subject_of(said["parts"])):
            return f"line {n} ({said['number']}) names other things than it was signed for"
        return signed_of(row["said"], row["signature"])
    except (ValueError, KeyError, TypeError, AttributeError):
        return f"line {n} cannot be read"


def sha_of(line: bytes) -> str:
    try:
        return digest(HEAD + json.loads(line)["said"].encode("utf-8"))
    except (ValueError, KeyError, TypeError, AttributeError):
        return ""


def subject_of(parts: list) -> str:
    return digest_of({f"{p['kind']}|{name}": sha for p in parts for name, sha in p["things"].items()})


def signed_of(text: str, signature: str) -> Signed:
    said = json.loads(text)
    kind, words, subject, things = str(said["kind"]), str(said["text"]), str(said["subject"]), _names(said.get("things"))
    parts = tuple(Part(str(p["kind"]), str(p["text"]), _names(p["things"]), dict(p.get("data") or {})) for p in said.get("parts") or ()) or (Part(kind, words, things, dict(said.get("data") or {})),)
    return Signed(str(said["number"]), str(said["when"]), kind, words, subject, str(said["key"]), things, parts, digest(HEAD + text.encode("utf-8")), str(signature), tuple(map(str, said.get("void") or ())))


def _names(things) -> dict:
    return {str(k): str(v) for k, v in (things or {}).items()}
