"""The book of what you signed: %USERPROFILE%\\EverydayAI\\signatures, on this PC only.

    keys.json           the public half of your key, and of the ones before it, and the name of one that was started. Nothing in it is secret.
    signatures.jsonl    one line for each signature: the text you signed, word for word, and the signature

Each text names the thing (a SHA-256), says in plain words what you approve, has a number and a time, and holds the SHA-256 of the line before it. So a line cannot be changed, put in
between, or taken out of the middle without it showing. Every line is checked with the public key before anybody relies on it.
One line can be about many things: it then holds the name and the SHA-256 of each, so that later every single one can be told apart.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from own_signature.hello import Hello, HelloError
from own_signature.rsa_check import BadKey, fingerprint, is_signed

KEYS, LINES = "keys.json", "signatures.jsonl"
HEAD = b"EverydayAI own signature 1\n"                 # in front of every text, so that a signature made for something else can never pass for one of these
SHA, TEXT_LIMIT, KEY_NAME = re.compile(r"[0-9a-f]{64}"), 500, "EverydayAI own signature "
TOO_QUICK = 0.5                                        # seconds: nobody types a PIN in that time
_lock = threading.Lock()


class BookError(Exception):
    """It was not signed, or the book cannot be read; the text is for the owner."""


@dataclass(frozen=True)
class Signed:
    """One line whose signature was checked."""
    number: str
    when: str
    kind: str
    text: str
    subject: str
    key: str
    things: dict = field(default_factory=dict)         # {name: SHA-256} when it is about many


def default_folder(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("USERPROFILE") or env.get("HOME") or ".") / "EverydayAI" / "signatures"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_of(files: dict) -> str:
    """One SHA-256 for many files: {path: SHA-256 of its content}. One signature is then enough for all of them, and every single one still counts."""
    return digest(json.dumps(sorted(files.items()), ensure_ascii=False).encode("utf-8"))


class Book:
    def __init__(self, folder=None, hello=None, clock=lambda: datetime.now().astimezone()):
        self.folder, self._hello, self._clock = Path(folder) if folder else default_folder(), hello or Hello(), clock

    # ---- the key

    def keys(self) -> list:
        """[{"name", "public", "made"}], the one in use last. [] before the first."""
        return self._key_file()[0]

    def _key_file(self) -> tuple:
        """([the keys], the name of a key that was asked for and never arrived here, or "")"""
        path = self.folder / KEYS
        if not path.exists():
            return [], ""
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            keys = data["keys"]
            for k in keys:
                fingerprint(k["public"])
                str(k["name"]), str(k["made"])
            return keys, str(data.get("started") or "")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise BookError(f"{KEYS} cannot be read ({type(exc).__name__}). It is left as it is") from exc

    def key_is_yours(self) -> bool:
        """Does Windows hold the key in use? A key that somebody only wrote in the file is not there. BookError when Windows gives no answer."""
        key = self.keys()[-1]
        try:
            return self._hello.state(key["name"]).public == key["public"]
        except HelloError as exc:
            if exc.status == "NotFound":
                return False
            raise BookError(str(exc)) from exc

    def new_key(self) -> dict:
        """Windows makes a key and asks for your PIN. The ones before stay in the list, because what they signed is still checked with them.
        The name is written down first. When something goes wrong after Windows made the key, the next try takes that one, without another PIN."""
        with _lock:
            keys, started = self._key_file()
            name = started or KEY_NAME + secrets.token_hex(8)
            try:
                public = self._started(started)
                if not public:
                    self._write(KEYS, json.dumps({"keys": keys, "started": name}, indent=1).encode("utf-8"))
                    public = self._hello.create(name).public
                fingerprint(public)
            except (HelloError, BadKey) as exc:
                raise BookError(str(exc)) from exc
            key = {"name": name, "public": public, "made": self._clock().isoformat(timespec="seconds")}
            self._write(KEYS, json.dumps({"keys": [*keys, key]}, indent=1).encode("utf-8"))
            return key

    def _started(self, name: str) -> str:
        """The public half of a key that Windows made at an earlier try, or ""."""
        if not name:
            return ""
        try:
            return self._hello.state(name).public
        except HelloError as exc:
            if exc.status == "NotFound":
                return ""
            raise

    # ---- signing

    def sign(self, kind: str, text: str, subject: str = "", things: dict | None = None) -> tuple:
        """Windows asks for your PIN and signs this text about this thing, or about these: {name: SHA-256}. -> (Signed, seconds it took).
        It is written down only when the signature is right and Windows took the time to ask."""
        subject = digest_of(things) if things else subject
        if not SHA.fullmatch(subject) or not text.strip() or not kind.strip() or not all(SHA.fullmatch(v) for v in (things or {}).values()):
            raise ValueError("a signature needs a kind, a text and the SHA-256 of the thing")
        with _lock:
            keys = self.keys()
            if not keys:
                raise BookError("There is no key yet")
            signed, wrong = self.check()
            if wrong:
                raise BookError("Nothing was signed: " + wrong[0])
            key = keys[-1]
            said = json.dumps({"number": f"S-{len(signed) + 1:04}", "when": self._clock().isoformat(timespec="seconds"), "kind": kind, "text": text[:TEXT_LIMIT], "subject": subject,
                               "key": fingerprint(key["public"]), "before": self._last(), **({"things": things} if things else {})}, ensure_ascii=False)
            try:
                answer = self._hello.sign(key["name"], HEAD + said.encode("utf-8"))
            except HelloError as exc:
                raise BookError(str(exc)) from exc
            if not is_signed(key["public"], HEAD + said.encode("utf-8"), answer.signature):
                raise BookError("Windows gave a signature that does not fit your key. It was not written down")
            if answer.seconds < TOO_QUICK:
                raise BookError(f"Windows signed in {answer.seconds:.1f} seconds, too quick for a PIN. So it did not ask you, and it proves nothing. It was not written down")
            line = json.dumps({"said": said, "signature": answer.signature}, ensure_ascii=False)
            self._write(LINES, self._bytes() + line.encode("utf-8") + b"\n")
            return _signed(said), answer.seconds

    # ---- checking

    def check(self) -> tuple:
        """-> ([Signed], [what is wrong]). A line is only in the first list when its signature is right and it follows the one before it."""
        by = {fingerprint(k["public"]): k["public"] for k in self.keys()}
        out, wrong, before = [], [], ""
        for n, line in enumerate(self._bytes().splitlines(), 1):
            try:
                row = json.loads(line)
                said = json.loads(row["said"])
                good = said["key"] in by and is_signed(by[said["key"]], HEAD + row["said"].encode("utf-8"), row["signature"])
                if not good:
                    wrong.append(f"line {n} is not what you signed")
                elif said["before"] != before or said["number"] != f"S-{n:04}":
                    wrong.append(f"line {n} ({said['number']}) does not follow the line before it: something was taken out or moved")
                elif said.get("things") and said["subject"] != digest_of(said["things"]):
                    wrong.append(f"line {n} ({said['number']}) names other things than it was signed for")
                else:
                    out.append(_signed(row["said"]))
            except (ValueError, KeyError, TypeError, AttributeError):
                wrong.append(f"line {n} cannot be read")
            before = digest(line)
        return out, wrong

    def signed_for(self, kind: str, subject: str):
        """The newest signature for exactly this thing, or None. None as well when the book is not in order: then it proves nothing."""
        signed, wrong = self.check()
        return None if wrong else next((s for s in reversed(signed) if (s.kind, s.subject) == (kind, subject)), None)

    def things_for(self, kind: str) -> dict:
        """{name: SHA-256} of everything you signed one by one or together under this kind; the newest signature of each counts. {} when the book is not in order."""
        signed, wrong = self.check()
        return {} if wrong else {name: sha for s in signed if s.kind == kind for name, sha in s.things.items()}

    # ---- files

    def _bytes(self) -> bytes:
        try:
            return (self.folder / LINES).read_bytes()
        except FileNotFoundError:
            return b""
        except OSError as exc:
            raise BookError(f"{LINES} cannot be read ({type(exc).__name__})") from exc

    def _last(self) -> str:
        lines = self._bytes().splitlines()
        return digest(lines[-1]) if lines else ""

    def _write(self, name: str, data: bytes):
        """Whole or not at all."""
        new = self.folder / (name + ".new")
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            with open(new, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(new, self.folder / name)
        except OSError as exc:
            raise BookError(f"{name} could not be written ({type(exc).__name__})") from exc


def _signed(text: str) -> Signed:
    said = json.loads(text)
    return Signed(*(str(said[k]) for k in ("number", "when", "kind", "text", "subject", "key")), {str(k): str(v) for k, v in (said.get("things") or {}).items()})
