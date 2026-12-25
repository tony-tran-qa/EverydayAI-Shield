"""The book of what you signed: %USERPROFILE%\\EverydayAI\\signatures, on this PC only.

    keys.json           the public half of your key, and of the ones before it, and the name of one that was started. Nothing in it is secret.
    signatures.jsonl    one line for each signature: the text you signed, word for word, and the signature
    ended.json          what you took back, and when. That needs no PIN, because less is allowed afterwards

Each text names the thing (a SHA-256), says in plain words what you approve, has a number and a time, and holds the SHA-256 of the line before it. So a line cannot be changed, put in
between, or taken out of the middle without it showing.

A program that runs as you can write in these files. So nothing in them is believed for itself (own_signature/windows.py):
- A line counts when Windows holds the key that signed it, or when you signed behind it with such a key: each line vouches for all the lines before it.
- For each signature a short mark stands in Windows' own log. A line that is missing in the book is noticed there, and so is something that you took back.
When anything is wrong, nothing counts until you put it in order (mend).

One line can be about many things: it then holds the name and the SHA-256 of each, so that later every single one can be told apart. It can also hold parts of several kinds, with one PIN.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import state_file
from own_signature import windows as win
from own_signature.hello import HelloError
from own_signature.lines import HEAD, SHA, Signed, digest, digest_of, plain, read, sha_of, signed_of, subject_of
from own_signature.rsa_check import BadKey, fingerprint, is_signed, is_signed_digest

KEYS, LINES, ENDED = "keys.json", "signatures.jsonl", "ended.json"
TEXT_LIMIT, KEY_NAME = 500, "EverydayAI own signature "
TOO_QUICK = 0.5                                        # seconds: nobody types a PIN in that time
MANY, MENDED = "many", "mended"
STRANGERS = 3                                          # so many keys that only Windows' log names are asked about
MARK_AGAIN = timedelta(days=1)                         # Windows' log forgets its oldest lines, so the newest mark is written again after a day
_lock = threading.Lock()


class BookError(Exception):
    """It was not signed, or the book cannot be read; the text is for the owner."""


class NotAsked(BookError):
    """Only for ask=False: Windows would have to be asked first, and that takes a moment."""


@dataclass
class Look:
    """The whole book, checked."""
    signed: list = field(default_factory=list)         # [Signed] that count, when nothing is wrong
    wrong: list = field(default_factory=list)          # what is wrong, in words. Then nothing counts
    waiting: list = field(default_factory=list)        # right in themselves, but Windows does not have the key any more. They count again when you sign behind them
    good: int = 0                                      # so many lines from the beginning are right
    void: tuple = ()                                   # what mend() has to name


def default_folder(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("USERPROFILE") or env.get("HOME") or ".") / "EverydayAI" / "signatures"


class Book:
    def __init__(self, folder=None, windows=None, clock=lambda: datetime.now().astimezone()):
        self.folder, self.windows, self._clock = Path(folder) if folder else default_folder(), windows or win.SHARED, clock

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

    def _holds(self, key: dict, ask: bool = True) -> bool:
        if not ask:
            if (known := self.windows.known(key)) is None:
                raise NotAsked("Windows was not asked for your key yet")
            return known
        try:
            return self.windows.holds(key)
        except HelloError as exc:
            raise BookError(str(exc)) from exc

    def key_is_yours(self) -> bool:
        """Does Windows hold the key in use? A key that somebody only wrote in the file is not there. BookError when Windows gives no answer."""
        return self._holds(self.keys()[-1])

    def new_key(self) -> dict:
        """Windows makes a key and asks for your PIN. The ones before stay in the list, because what they signed is still checked with them.
        The name is written down first. When something goes wrong after Windows made the key, the next try takes that one, without another PIN."""
        with _lock:
            return self._new_key(*self._key_file())

    def _new_key(self, keys: list, started: str = "") -> dict:
        name = started or KEY_NAME + secrets.token_hex(8)
        try:
            public = self._started(started)
            if not public:
                self._write(KEYS, {"keys": keys, "started": name})
                public = self.windows.create(name).public
            fingerprint(public)
        except (HelloError, BadKey) as exc:
            raise BookError(str(exc)) from exc
        key = {"name": name, "public": public, "made": self._now()}
        self._write(KEYS, {"keys": [*keys, key]})
        return key

    def _started(self, name: str) -> str:
        """The public half of a key that Windows made at an earlier try, or ""."""
        if not name:
            return ""
        try:
            return self.windows.state(name).public
        except HelloError as exc:
            if exc.status == "NotFound":
                return ""
            raise

    # ---- signing

    def sign(self, kind: str, text: str, subject: str = "", things: dict | None = None, data: dict | None = None, again: bool = False) -> tuple:
        """Windows asks for your PIN and signs this text about this thing, or about these: {name: SHA-256}. -> (Signed, seconds it took).
        It is written down only when the signature is right and Windows took the time to ask. `again`: with this one you say that what you signed with an earlier key is still yours."""
        return self._sign({"kind": kind, "text": text[:TEXT_LIMIT], "subject": digest_of(things) if things else subject, **({"things": things} if things else {}), **({"data": data} if data else {})}, again)

    def sign_together(self, parts: list) -> tuple:
        """One PIN for things of several kinds: [Part]. -> (Signed, seconds it took)"""
        if len(parts) == 1:
            return self.sign(parts[0].kind, parts[0].text, things=parts[0].things, data=parts[0].data)
        rows = [{"kind": p.kind, "text": p.text[:TEXT_LIMIT], "things": p.things, **({"data": p.data} if p.data else {})} for p in parts]
        return self._sign({"kind": MANY, "text": "; ".join(p.text for p in parts)[:TEXT_LIMIT], "subject": subject_of(rows), "parts": rows})

    def _sign(self, what: dict, again: bool = False) -> tuple:
        parts = what.get("parts") or [what]
        if not SHA.fullmatch(what["subject"]) or not all(p["text"].strip() and p["kind"].strip() for p in parts) or not all(SHA.fullmatch(sha) for p in parts for sha in (p.get("things") or {}).values()):
            raise ValueError("a signature needs a kind, a text and the SHA-256 of the thing")
        with _lock:
            if not self.keys():
                raise BookError("There is no key yet")
            look = self.look()
            if look.wrong:
                raise BookError("Nothing was signed: " + look.wrong[0])
            if look.waiting and not again:
                raise BookError("Nothing was signed: Windows does not have the key any more with which you signed before. Look at the card Own Signature first")
            rows, key = self._bytes().splitlines(), self.keys()[-1]
            line, one, seconds = self._signature(key, rows, what)
            self._put([*rows, line])
            self._mark(key, one)
            return one, seconds

    def _put(self, rows: list):
        self._write(LINES, b"".join(r + b"\n" for r in rows))

    def _signature(self, key: dict, rows: list, what: dict) -> tuple:
        """Windows signs one more line behind these. -> (the line, Signed, seconds). Nothing is written down yet."""
        said = json.dumps({"number": f"S-{len(rows) + 1:04}", "when": self._now(), "key": fingerprint(key["public"]), "before": digest(rows[-1]) if rows else "", **what}, ensure_ascii=False)
        data = HEAD + said.encode("utf-8")
        try:
            answer = self.windows.sign(key["name"], data)
        except HelloError as exc:
            raise BookError(str(exc)) from exc
        if not is_signed(key["public"], data, answer.signature):
            raise BookError("Windows gave a signature that does not fit your key. It was not written down")
        if answer.seconds < TOO_QUICK:
            raise BookError(f"Windows signed in {answer.seconds:.1f} seconds, too quick for a PIN. So it did not ask you, and it proves nothing. It was not written down")
        return json.dumps({"said": said, "signature": answer.signature}, ensure_ascii=False).encode("utf-8"), signed_of(said, answer.signature), answer.seconds

    # ---- checking

    def look(self, ask: bool = True) -> Look:
        """Read the book and compare it with what Windows says. BookError when that is not possible. ask=False: with what Windows said before, for the window's own thread; NotAsked when that is nothing."""
        keys = {fingerprint(k["public"]): k for k in self.keys()}
        rows, right, wrong, before = self._bytes().splitlines(), [], {}, ""
        for n, line in enumerate(rows, 1):
            one = read(n, line, keys, before)
            if isinstance(one, str):
                wrong[n] = one
            else:
                right.append((n, one))
            before = digest(line)
        sure = next((n for n, s in reversed(right) if self._holds(keys[s.key], ask)), 0)
        if sure:
            wrong.update({n: f"line {n} ({s.number}) is signed with a key that Windows does not have, so it is not yours" for n, s in right if n > sure})
        counted, waiting = [s for n, s in right if n <= sure], [] if sure else [s for _n, s in right]
        gone, void = self._missing(keys, {s.sha for _n, s in right} | {sha for s in counted + waiting for sha in s.void}, {f"S-{n:04}" for n in wrong}, ask)
        return Look(counted, [wrong[n] for n in sorted(wrong)] + gone, waiting, min(sure, *(n - 1 for n in wrong)) if wrong else sure, void)

    def _missing(self, keys: dict, known: set, told: set, ask: bool) -> tuple:
        """What Windows' own log says and the book does not. -> ([in words], (what mend() names)). `told`: the numbers of lines that are wrong anyway; they are not named twice."""
        out, asked, strange = {}, [], []
        for m in reversed(self.windows.marks(ask)):                  # the oldest first: a program that adds lines of its own can only add them behind yours
            sha = m.get("sha", "")
            if m.get("kind") != "signed" or sha in known or sha in out or digest(plain(m)) in known:
                continue
            try:
                key = (m["name"], m["public"])
                mine = is_signed_digest(m["public"], bytes.fromhex(sha), m["signature"])
                if mine and fingerprint(m["public"]) not in keys:
                    asked += [key] if key not in asked else []
                    mine = key in asked[:STRANGERS] and self._holds(m, ask)
            except (KeyError, ValueError):
                mine = False
            if mine:
                out[sha] = "" if m.get("number") in told else f"{m.get('number', 'A signature')}, signed {m.get('when', '')[:16].replace('T', ' ')}, is not in the book any more. Windows' own log still knows it"
            else:
                strange.append(digest(plain(m)))
        words = [w for w in reversed(out.values()) if w] + ([f"{len(strange)} line(s) in Windows' own log carry the name of Shield and are not from Shield"] if strange else [])
        return words, (*out, *strange)

    def check(self) -> tuple:
        """-> ([Signed], [what is wrong]). A line is only in the first list when it is really yours."""
        look = self.look()
        return look.signed, look.wrong

    def signed_for(self, kind: str, subject: str):
        """The newest signature for exactly this thing, or None. None as well when the book is not in order: then it proves nothing."""
        look = self.look()
        return None if look.wrong else next((s for s in reversed(look.signed) if (s.kind, s.subject) == (kind, subject)), None)

    def parts_of(self, kind: str, ask: bool = True) -> list:
        """[(Signed, Part)] of everything you signed under this kind, the oldest first. [] when the book is not in order."""
        look = self.look(ask)
        return [] if look.wrong else [(s, p) for s in look.signed for p in s.parts if p.kind == kind]

    def things_for(self, kind: str, ask: bool = True) -> dict:
        """{name: SHA-256} of everything you signed one by one or together under this kind and did not take back; the newest signature of each counts. {} when the book is not in order."""
        ends, out = self.ends(ask), {}
        for s, p in self.parts_of(kind, ask):
            for name, sha in p.things.items():
                out[name] = (sha, s.when)
        return {name: sha for name, (sha, when) in out.items() if ends.first(kind, name, sha, when) is None}

    # ---- taking back

    def end(self, kind: str, name: str, sha: str):
        """You take back what you signed for this thing, from now on. It needs no PIN: less is allowed afterwards. It stands in the file and in Windows' log, so deleting one of them does not undo it."""
        with _lock:
            what, when = _ending(kind, name, sha), self._now()
            kept = _pairs(state_file.read(self.folder / ENDED, dict) or {})
            self._write(ENDED, {"ended": [[a, b] for a, b in sorted({*kept, (what, when)})]})
            self._try_mark(kind="ended", what=what, at=when)

    def ends(self, ask: bool = True) -> Ends:
        found = set(_pairs(state_file.read(self.folder / ENDED, dict) or {}))
        return Ends(found | {(m["what"], m["at"]) for m in self.windows.marks(ask) if m.get("kind") == "ended" and "what" in m and "at" in m})

    # ---- the second place

    def _mark(self, key: dict, one: Signed) -> bool:
        return self._try_mark(kind="signed", number=one.number, when=one.when, at=self._now(), name=key["name"], public=key["public"], sha=one.sha, signature=one.signature)

    def _try_mark(self, **what) -> bool:
        try:
            self.windows.mark(**what)
            return True
        except OSError:
            return False                                             # it is signed all the same; keep_marks() tries again

    def keep_marks(self) -> bool:
        """The mark of the newest line is written again when it is a day old or not there any more, and so is what you took back. False when Windows did not take it."""
        look = self.look()
        if look.wrong or not look.signed:
            return True
        newest, since, marks = look.signed[-1], self._clock() - MARK_AGAIN, self.windows.marks()
        fresh = any(m.get("sha") == newest.sha and (_time(m.get("at")) or since) > since for m in marks)
        there = {m.get("what") for m in marks}
        return all([fresh or self._mark(next(k for k in self.keys() if fingerprint(k["public"]) == newest.key), newest),
                    *(self._try_mark(kind="ended", what=what, at=when) for what, when in sorted(self.ends().all) if what not in there)])

    # ---- when something is wrong

    def mend(self) -> tuple:
        """You go on with the lines that are right. What was there before is kept under another name, and you sign that what is missing does not count any more. -> (Signed, seconds, how many lines stay)"""
        with _lock:
            look = self.look()
            if not look.wrong:
                raise BookError("There is nothing to put in order")
            rows, keys = self._bytes().splitlines(), self.keys()
            named = [{"name": m.get("name", ""), "public": m.get("public", ""), "made": m.get("when", "")} for m in self.windows.marks() if m.get("sha") in look.void]       # when the list of keys is gone as well
            key, signers = next((k for k in [*reversed(keys), *named] if self._holds(k)), None), {s.key for s in look.signed[:look.good]}
            stay = [k for k in keys if k != key and fingerprint(k["public"]) in signers]
            if keys != [*stay, key]:
                self._keep(KEYS)
                key = self._new_key(stay) if key is None else key
                self._write(KEYS, {"keys": [*stay, key]})
            text = f"I go on with {'the first ' + str(look.good) + ' line(s) of this book' if look.good else 'a new book'}. What was added or is missing does not count: {'; '.join(look.wrong)}"
            void = [*look.void, *(sha for r in rows[look.good:] if (sha := sha_of(r)))]                     # Windows' log keeps the marks of the lines that go now
            line, one, seconds = self._signature(key, rows[:look.good], {"kind": MENDED, "text": text[:TEXT_LIMIT], "subject": digest(plain(void)), "void": void})
            self._keep(LINES)
            self._put([*rows[:look.good], line])
            self._mark(key, one)
            return one, seconds, look.good

    def _keep(self, name: str):
        path = self.folder / name
        if path.exists():
            state_file.save(path.with_name(f"{name}.kept-{self._clock():%Y%m%d-%H%M%S}"), path.read_bytes())

    # ---- files

    def _now(self) -> str:
        return self._clock().isoformat(timespec="seconds")

    def _bytes(self) -> bytes:
        try:
            return (self.folder / LINES).read_bytes()
        except FileNotFoundError:
            return b""
        except OSError as exc:
            raise BookError(f"{LINES} cannot be read ({type(exc).__name__})") from exc

    def _write(self, name: str, data):
        """Whole or not at all."""
        try:
            state_file.save(self.folder / name, data if isinstance(data, bytes) else json.dumps(data, indent=1).encode("utf-8"))
        except OSError as exc:
            raise BookError(f"{name} could not be written ({type(exc).__name__})") from exc


@dataclass(frozen=True)
class Ends:
    """What you took back: {(what, when)}."""
    all: set

    def first(self, kind: str, name: str, sha: str, since: str):
        """When this was taken back for the first time after it was signed, or None."""
        what, start = _ending(kind, name, sha), _time(since)
        return min((t for w, when in self.all if w == what and (t := _time(when)) and start and t >= start), default=None)


def _ending(kind: str, name: str, sha: str) -> str:
    return digest(f"{kind}|{name}|{sha}".encode())


def _pairs(data: dict) -> list:
    rows = data.get("ended")
    return [(r[0], r[1]) for r in rows if isinstance(r, list) and len(r) == 2 and all(isinstance(x, str) for x in r)] if isinstance(rows, list) else []


def _time(text):
    try:
        return datetime.fromisoformat(text).astimezone()
    except (TypeError, ValueError):
        return None
