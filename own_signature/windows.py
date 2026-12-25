"""What only Windows can say about your signature.

A program that runs as you can write in every file of yours, so also in the book of signatures. Two things it cannot do: put a key into Windows without your PIN, and take a line out of
Windows' own Application log without administrator rights. So Windows is asked about both, and the files are believed only as far as they agree with it.

    holds(key)    does Windows hold this key?
    marks()       the second place: for each signature one short line in Windows' log, so that a missing signature is noticed. mark() adds one
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET

from own_signature.hello import Hello, HelloError
from process_utils import run_hidden

SOURCE, EVENT = "EverydayAI-Shield", 4710
HEAD = "EverydayAI signature mark 1 "
MOST = 1000                                           # so many of the newest marks are read; there are one or two a day
DAY, AGAIN, LOG_FOR = 24 * 3600, 300, 600             # seconds: a yes about a key counts for a day, a no or no answer for five minutes, what the log said for ten


class EventLog:
    """Windows' Application log. Every program can add a line to it; only an administrator can clear it, and nobody can change one line."""

    def __init__(self, run=run_hidden, api=None):
        self._run, self._api = run, api

    def add(self, text: str):
        """OSError when Windows does not take it."""
        import ctypes
        if self._api is None and os.name != "nt":
            raise OSError("this log is a part of Windows")
        api, texts = self._api or ctypes.WinDLL("advapi32"), (ctypes.c_wchar_p * 1)(text)
        api.RegisterEventSourceW.restype = ctypes.c_void_p
        source = api.RegisterEventSourceW(None, ctypes.c_wchar_p(SOURCE))
        if not source:
            raise OSError("Windows did not open its log")
        source = ctypes.c_void_p(source)
        try:
            if not api.ReportEventW(source, 4, 0, EVENT, None, 1, 0, texts, None):            # 4: information
                raise OSError("Windows did not write in its log")
        finally:
            api.DeregisterEventSource(source)

    def texts(self) -> list:
        """What stands there under Shield's name, the newest first. OSError when Windows does not say."""
        tool = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32", "wevtutil.exe")
        try:
            out = self._run([tool, "qe", "Application", f"/q:*[System[Provider[@Name='{SOURCE}'] and (EventID={EVENT})]]", f"/c:{MOST}", "/rd:true", "/f:xml"],
                            capture_output=True, encoding="utf-8", errors="replace", timeout=20)
            if out.returncode:
                raise OSError("Windows did not show its log")
            found = ET.fromstring("<all>" + re.sub(r"<\?xml[^>]*\?>", "", out.stdout) + "</all>")
        except (ET.ParseError, subprocess.SubprocessError) as exc:
            raise OSError(f"Windows' log could not be read ({type(exc).__name__})") from exc
        return [e.text or "" for e in found.iter() if e.tag.endswith("}Data")]


class Windows:
    """Its answers are remembered while this program runs. They are never written down: a file could be changed."""

    def __init__(self, hello=None, log=None, clock=time.monotonic):
        self.hello, self.log, self._clock = hello or Hello(), log or EventLog(), clock
        self._keys: dict = {}                         # (name, public half) -> (when Windows was asked, True, False, or why it gave no answer)
        self._read: tuple = (None, [])
        self.silent = ""                              # why the last question about a key got no answer; "" when it got one
        self.unread = ""                              # why the log could not be read; "" when it could

    # ---- the key

    def state(self, name: str):
        return self.hello.state(name)

    def create(self, name: str):
        answer = self.hello.create(name)
        self._keys[(name, answer.public)] = (self._clock(), True)
        return answer

    def sign(self, name: str, data: bytes):
        return self.hello.sign(name, data)

    def known(self, key: dict):
        """The last answer about this key, without asking: True, False, or None when there is none."""
        answer = self._keys.get((key["name"], key["public"]), (None, None))[1]
        return answer if isinstance(answer, bool) else None

    def holds(self, key: dict) -> bool:
        """A key that somebody only wrote in a file is not there. HelloError when Windows gives no answer and never said yes."""
        one, now = (key["name"], key["public"]), self._clock()
        at, answer = self._keys.get(one, (None, None))
        if at is None or now - at > (DAY if answer is True else AGAIN):
            try:
                answer, self.silent = self.state(key["name"]).public == key["public"], ""
            except HelloError as exc:
                self.silent = "" if exc.status == "NotFound" else str(exc)
                answer, at = (False, now) if exc.status == "NotFound" else (True, now - DAY + AGAIN) if answer is True else (str(exc), now)
            else:
                at = now
            self._keys[one] = (at, answer)
        if isinstance(answer, str):
            raise HelloError(answer)
        return answer

    # ---- the second place

    def marks(self, ask: bool = True) -> list:
        """[mark], the newest first. When the log cannot be read: what was read before, and `unread` says why. ask=False: only what was read before."""
        at, found = self._read
        if ask and (at is None or self._clock() - at > LOG_FOR):
            try:
                found, self.unread = [m for m in map(_mark, self.log.texts()) if m], ""
            except OSError as exc:
                self.unread = str(exc)
            self._read = (self._clock(), found)
        return found

    def mark(self, **what):
        """Add one. OSError when Windows does not take it."""
        self.log.add(HEAD + json.dumps(what))
        self._read = (self._read[0], [_mark(HEAD + json.dumps(what)), *self._read[1]])


def _mark(text: str):
    try:
        data = json.loads(text.removeprefix(HEAD)) if text.startswith(HEAD) else None
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) and all(isinstance(v, str) for v in data.values()) else None


SHARED = Windows()                                    # one for the whole program, so that Windows is asked once and not by every check
