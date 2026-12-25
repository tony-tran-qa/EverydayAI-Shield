"""Sign-And-Recognize, the product's half. Copy this one file into your product; it needs nothing but Python.

    from sign_and_recognize import Product
    me = Product("JobGuard", hosts=["web.archive.org"], why="looks up companies")      # hosts=["*"]: any website; each one is named in the note
    me.did("web.archive.org", "old copies of a company's site")                         # right before the connection

The first line asks Shield to recognise the product, started from this folder (or `folder=`). You answer in Shield, once, with your PIN. Until then, and on a PC without Shield, `did` does nothing.
Each note is one signed line in %USERPROFILE%\\EverydayAI\\products\\<name>. It holds the name of the host, never a full address, and it never leaves this PC.
A product must never fail because of this file, so nothing here raises an error.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from pathlib import Path

VERSION = 1
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,30}")
HOST = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")            # a name with a dot, no address with numbers
HEAD = b"EverydayAI product note 1\n"
KEEP_DAYS, MAX_FILE, MAX_TEXT = 7, 1024 * 1024, 200


def default_root() -> Path:
    return Path(os.environ.get("USERPROFILE") or os.environ.get("HOME") or ".") / "EverydayAI" / "products"


def seal(key: str, said: str) -> str:
    return hmac.new(key.encode("ascii"), HEAD + said.encode("utf-8"), hashlib.sha256).hexdigest()


class Product:
    def __init__(self, name: str, hosts, why: str, folder=None, root=None, clock=time.time):
        self.name, self._clock = str(name), clock
        self.folder = Path(root or default_root()) / self.name
        self._ask({"name": self.name, "hosts": sorted({str(h).lower() for h in hosts}), "why": str(why)[:MAX_TEXT], "folder": str(folder or Path(__file__).resolve().parent)})

    def _ask(self, request: dict):
        """Write down what the product would like, when it is new. Only the owner can answer, in Shield."""
        try:
            if not NAME.fullmatch(self.name) or not self.folder.parent.parent.is_dir():         # no EverydayAI on this PC: leave nothing behind
                return
            path, text = self.folder / "request.json", json.dumps(request, indent=1, ensure_ascii=False)
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                self.folder.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
        except (OSError, ValueError):
            pass

    def did(self, host: str, why: str = "", what: str = "connect") -> bool:
        """Sign one note. -> was it written?"""
        try:
            key = (self.folder / "key").read_text(encoding="ascii").strip()
            now, host = self._clock(), str(host).lower().rstrip(".")
            if not HOST.fullmatch(host):
                return False
            said = json.dumps({"product": self.name, "when": now, "pid": os.getpid(), "what": str(what)[:20], "host": host, "why": str(why)[:MAX_TEXT]}, ensure_ascii=False)
            path = self.folder / f"notes-{time.strftime('%Y-%m-%d', time.localtime(now))}.jsonl"
            if not path.exists():
                self._tidy(now)
            elif path.stat().st_size > MAX_FILE:
                return False
            with open(path, "ab") as fh:
                fh.write(json.dumps({"said": said, "seal": seal(key, said)}, ensure_ascii=False).encode("utf-8") + b"\n")
            return True
        except (OSError, ValueError, OverflowError):
            return False

    def _tidy(self, now: float):
        oldest = time.strftime("%Y-%m-%d", time.localtime(now - KEEP_DAYS * 86400))
        for path in self.folder.glob("notes-*.jsonl"):
            if path.name[6:16] < oldest:
                path.unlink()
