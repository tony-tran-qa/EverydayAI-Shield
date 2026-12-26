"""Copies of your project files, so that a change can be looked at and put back.

A snapshot is a list: every file of a folder with its size, time and SHA-256. The content is kept once per SHA-256, compressed. A later look reads
only files whose size or time is new, so it is quick and small. Everything is in %USERPROFILE%\\EverydayAI\\undo and never leaves this PC.

Not copied, only listed: files that usually hold keys or passwords, files over 5 MB. Not listed: what tools make again, and what git ignores.
Links to other places are never followed.
"""
from __future__ import annotations

import fnmatch
import gzip
import hashlib
import json
import os
import re
import shutil
import stat
import threading
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

MAX_FILE, MAX_FILES, MAX_NEW = 5 * 1024 * 1024, 20000, 300 * 1024 * 1024
SECRET_NAMES = (".env", ".env.*", "*.env", "*.pem", "*.key", "*.pfx", "*.p12", "*.ppk", "*.kdbx", "*.jks", "id_rsa*", "id_ed25519*", "id_ecdsa*", "id_dsa*", ".npmrc", ".pypirc", ".netrc", "_netrc", "auth.json", "config.local.json")
SECRET_WORDS, PROGRAM_TEXT = ("credentials", "secret", "token", "password"), (".py", ".js", ".ts", ".tsx", ".jsx", ".cs", ".java", ".go", ".rs", ".c", ".cpp", ".h", ".ps1", ".bat",
                                                                                  ".sh", ".html", ".css", ".md")      # token_count.py is a program, token.txt is not
NO_CONTENT = {"secret": "its name says it can hold keys or passwords", "big": "it is over 5 MB", "unread": "it could not be read"}
STAMP, STAMP_RX, TMP, START = "%Y%m%d-%H%M%S-%f", re.compile(r"\d{8}-\d{6}-\d{6}"), ".undo-tmp", "start"
_lock = threading.RLock()


class UndoError(Exception):
    """Something could not be kept or put back; the text is for the owner."""


def default_root(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("USERPROFILE") or env.get("HOME") or ".") / "EverydayAI" / "undo"


@dataclass(frozen=True)
class Kept:
    """One file in a snapshot. `sha` is empty when the content is not kept; `why` then says the reason."""
    size: int
    time: int
    sha: str = ""
    why: str = ""

    def same(self, other) -> bool:
        return other is not None and (self.sha == other.sha if self.sha and other.sha else (self.size, self.time) == (other.size, other.time))


@dataclass
class Snapshot:
    folder: str
    taken: str                                       # STAMP, also its name
    files: dict = field(default_factory=dict)        # {path with /: Kept}
    unread: list = field(default_factory=list)       # sub-folders that could not be opened

    @property
    def when(self) -> datetime:
        return datetime.strptime(self.taken, STAMP)


def is_secret(name: str) -> bool:
    name = name.lower()
    return any(fnmatch.fnmatchcase(name, rule) for rule in SECRET_NAMES) or (any(w in name for w in SECRET_WORDS) and not name.endswith(PROGRAM_TEXT))


def walk(folder: Path, skip, ignored_in=lambda _repo: ()) -> tuple:
    """-> ({path: (size, time)}, [sub-folders that could not be opened]). `ignored_in(repo folder)`: the paths git leaves out there; a folder ends with /."""
    found, unread, todo, ignored = {}, [], [""], set()
    while todo:
        rel = todo.pop()
        try:
            with os.scandir(folder / rel) as listing:
                entries = list(listing)
                if any(e.name == ".git" for e in entries):
                    ignored |= {f"{rel}/{p}" if rel else p for p in ignored_in(folder / rel)}
                for e in entries:
                    name = f"{rel}/{e.name}" if rel else e.name
                    if e.is_dir(follow_symlinks=False):
                        if e.name.lower() not in skip and name + "/" not in ignored and not getattr(os.path, "isjunction", lambda _p: False)(e.path):
                            todo.append(name)
                    elif e.is_file(follow_symlinks=False) and name not in ignored and not e.name.endswith(TMP):
                        if len(found) >= MAX_FILES:
                            raise UndoError(f"it has more than {MAX_FILES} files. List its subfolders instead")
                        s = e.stat(follow_symlinks=False)
                        found[name] = (s.st_size, s.st_mtime_ns)
        except OSError:
            if not rel:
                raise
            unread.append(rel)
    return found, unread


def _these(folder: Path, names) -> dict:
    out = {}
    for name in names:
        try:
            s = _inside(folder, name).stat()
            out[name] = (s.st_size, s.st_mtime_ns)
        except FileNotFoundError:
            pass
    return out


class Store:
    def __init__(self, root=None):
        self.root = Path(root) if root else default_root()

    # ---- content

    def _blob(self, sha: str) -> Path:
        return self.root / "content" / sha[:2] / (sha + ".z")

    def put(self, data: bytes) -> str:
        sha = hashlib.sha256(data).hexdigest()
        path = self._blob(sha)
        if not path.exists():
            _write(path, zlib.compress(data, 6))
        return sha

    def get(self, sha: str) -> bytes:
        try:
            data = zlib.decompress(self._blob(sha).read_bytes())
        except (OSError, zlib.error) as exc:
            raise UndoError(f"The kept copy cannot be read ({type(exc).__name__}).") from exc
        if hashlib.sha256(data).hexdigest() != sha:
            raise UndoError("The kept copy was changed after it was made. It is not used.")
        return data

    # ---- snapshots

    def _place(self, folder) -> Path:
        return self.root / "folders" / hashlib.sha256(os.path.normcase(str(folder)).encode("utf-8")).hexdigest()[:20]

    def folders(self) -> list:
        """The folders there are snapshots of, as they were named when they were taken."""
        out = []
        for place in sorted((self.root / "folders").glob("*")):
            for name in reversed(_names(place)):
                try:
                    with gzip.open(place / f"{name}.json.gz", "rt", encoding="utf-8") as fh:
                        out.append(str(json.load(fh)["folder"]))
                    break
                except (OSError, EOFError, ValueError, KeyError, TypeError, zlib.error):
                    continue
        return out

    def names(self, folder) -> list:
        """The snapshots of a folder, oldest first."""
        return _names(self._place(folder))

    def load(self, folder, name: str) -> Snapshot:
        try:
            with gzip.open(self._place(folder) / f"{name}.json.gz", "rt", encoding="utf-8") as fh:
                data = json.load(fh)
            datetime.strptime(data["taken"], STAMP)
            return Snapshot(str(folder), data["taken"], {str(p): Kept(int(v[0]), int(v[1]), str(v[2]), str(v[3])) for p, v in data["files"].items()}, [str(u) for u in data["unread"]])
        except (OSError, EOFError, ValueError, KeyError, TypeError, IndexError, AttributeError, zlib.error) as exc:
            raise UndoError(f"The snapshot {name} cannot be read ({type(exc).__name__}).") from exc

    def _save(self, snap: Snapshot, name: str = ""):
        text = json.dumps({"folder": snap.folder, "taken": snap.taken, "files": {p: [k.size, k.time, k.sha, k.why] for p, k in snap.files.items()}, "unread": snap.unread})
        _write(self._place(snap.folder) / f"{name or snap.taken}.json.gz", gzip.compress(text.encode("utf-8"), 6))

    def newest(self, folder) -> Snapshot | None:
        """The newest snapshot that can be read."""
        for taken in reversed(self.names(folder)):
            try:
                return self.load(folder, taken)
            except UndoError:
                continue
        return None

    def take(self, folder: Path, skip=(), ignored_in=lambda _repo: (), now: datetime | None = None, only=()) -> Snapshot:
        """Look at the folder. A new snapshot is written only when something changed since the newest one. `only`: just these files in it, for a folder that holds much else."""
        with _lock:
            last = self.newest(folder)
            before = last.files if last else {}
            found, unread = (_these(folder, only), []) if only else walk(folder, skip, ignored_in)
            files, new = {}, 0
            for path, (size, when) in found.items():
                old = before.get(path)
                if old and (old.size, old.time) == (size, when) and old.why != "unread":
                    files[path] = old
                    continue
                if is_secret(path.rsplit("/", 1)[-1]) or size > MAX_FILE:
                    files[path] = Kept(size, when, "", "secret" if size <= MAX_FILE else "big")
                    continue
                new += size
                if new > MAX_NEW:
                    raise UndoError(f"more than {MAX_NEW // 1024 ** 2} MB would have to be copied at once. List its subfolders instead")
                try:
                    files[path] = Kept(size, when, self.put((folder / path).read_bytes()))
                except _NotKept as exc:
                    raise UndoError(f"the copies cannot be written ({exc})") from exc
                except OSError:
                    files[path] = Kept(size, when, "", "unread")
            for path, old in before.items():                    # a folder that cannot be opened now: its files are not gone
                if any(path.startswith(u + "/") for u in unread):
                    files[path] = old
            has_start = (self._place(folder) / f"{START}.json.gz").exists()
            if last and files == before:
                if not has_start:
                    self.set_start(folder, last)
                return last
            moment = now or datetime.now()
            snap = Snapshot(str(folder), self._next(last, moment), files, unread)
            try:
                self._save(snap)
                if not has_start:
                    self._save(last or snap, START)
            except _NotKept as exc:
                raise UndoError(f"the snapshot cannot be written ({exc})") from exc
            return snap

    @staticmethod
    def _next(last: Snapshot | None, moment: datetime) -> str:
        """The name of a new snapshot: always after the last one, also when the clock was set back."""
        taken = moment.strftime(STAMP)
        return taken if last is None or taken > last.taken else (last.when + timedelta(microseconds=1)).strftime(STAMP)

    def _remember(self, folder, path: str, target: Path, sha: str, moment: datetime):
        """What a file holds right before it is put back is a version like any other, so tidying does not take it."""
        self.put(target.read_bytes())
        last = self.newest(folder)
        if last and (path not in last.files or last.files[path].sha != sha):
            s = target.stat()
            self._save(Snapshot(str(folder), self._next(last, moment), {**last.files, path: Kept(s.st_size, s.st_mtime_ns, sha)}, last.unread))

    # ---- the starting point

    def start(self, folder) -> Snapshot | None:
        """What changes are compared with: a list of its own, so accepting a file never takes a snapshot away. None before the first look."""
        return self.load(folder, START) if (self._place(folder) / f"{START}.json.gz").exists() else None

    def set_start(self, folder, snap: Snapshot):
        try:
            self._save(snap, START)
        except _NotKept as exc:
            raise UndoError(f"The starting point was not changed ({exc}).") from exc

    def accept(self, folder, path: str, to: Kept | None):
        """This one file is as it should be: the starting point takes it over."""
        with _lock:
            snap = self.start(folder)
            if snap is None:
                raise UndoError("There is no starting point yet. Press Scan Now first.")
            snap.files.pop(path, None)
            if to is not None:
                snap.files[path] = to
            self.set_start(folder, snap)

    # ---- keeping it small

    def size(self) -> int:
        return sum(p.stat().st_size for p in self.root.rglob("*") if p.is_file()) if self.root.is_dir() else 0

    def tidy(self, keep_days: int, keep_mb: int, now: datetime | None = None) -> int:
        """Remove snapshots older than keep_days, then the oldest ones while the store is over keep_mb. The starting point and the newest stay.
        Content that no snapshot needs any more goes too. Nothing is removed while a snapshot cannot be read. -> snapshots removed"""
        with _lock:
            now, places = now or datetime.now(), [p for p in (self.root / "folders").glob("*") if p.is_dir()]
            all_ = [(n, place / f"{n}.json.gz") for place in places for n in _names(place)[:-1]]
            all_.sort()
            old = [(n, p) for n, p in all_ if now - datetime.strptime(n, STAMP) > timedelta(days=keep_days)]
            for _n, path in old:
                path.unlink()
            removed, rest = len(old), all_[len(old):]
            if old or self.size() > keep_mb * 1024 * 1024:
                self._sweep()
            while rest and self.size() > keep_mb * 1024 * 1024:
                part, rest = rest[:max(1, len(rest) // 4)], rest[max(1, len(rest) // 4):]
                for _n, path in part:
                    path.unlink()
                removed += len(part)
                self._sweep()
            return removed

    def _sweep(self):
        used = set()
        for path in (self.root / "folders").glob("*/*.json.gz"):
            try:
                with gzip.open(path, "rt", encoding="utf-8") as fh:
                    used |= {v[2] for v in json.load(fh)["files"].values()}
            except (OSError, EOFError, ValueError, KeyError, TypeError, IndexError, AttributeError, zlib.error):
                return
        for path in (self.root / "content").glob("*/*.z"):
            if path.stem not in used:
                path.unlink()

    # ---- putting back

    def state_of(self, folder: Path, path: str) -> str:
        """SHA-256 of the file as it is now, '' when there is none."""
        try:
            return hashlib.sha256(_inside(folder, path).read_bytes()).hexdigest()
        except FileNotFoundError:
            return ""
        except OSError as exc:
            raise UndoError(f"The file cannot be read ({type(exc).__name__}). Close the program that uses it and try again.") from exc

    def put_back(self, folder: Path, path: str, to: str, shown: str, now: datetime | None = None) -> str:
        """Give the file the content `to` ('' = there was no such file). Only when it still is what you were `shown`. What it holds now is kept first.
        A file that was not there before is not deleted but moved to the undo folder. -> what was done"""
        with _lock:
            target = _inside(folder, path)
            if self.state_of(folder, path) != shown:
                raise UndoError("The file changed again since you were shown it. Close this window and open it again.")
            data = self.get(to) if to else b""
            try:
                if shown:
                    self._remember(folder, path, target, shown, now or datetime.now())
                if to:
                    mode = stat.S_IMODE(target.stat().st_mode) if shown else None
                    _write(target, data, mode)
                    return "put back"
                if not shown:
                    return "it is gone already"
                aside = self.root / "moved" / (now or datetime.now()).strftime(STAMP) / path
                aside.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(target), str(aside))
                return f"moved to {aside}"
            except _NotKept as exc:
                raise UndoError(f"Nothing was changed: the file cannot be written ({exc}).") from exc
            except OSError as exc:
                raise UndoError(f"The file was not put back ({type(exc).__name__}). Close the program that uses it and try again.") from exc


def _names(place: Path) -> list:
    return sorted(n for n in (p.name[:-8] for p in place.glob("*.json.gz")) if STAMP_RX.fullmatch(n))


class _NotKept(Exception):
    """A file could not be written."""


def _write(path: Path, data: bytes, mode=None):
    """Whole or not at all."""
    tmp = path.with_name(f"{path.name}.{os.getpid()}-{threading.get_ident()}{TMP}")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_bytes(data)
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except OSError as exc:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise _NotKept(type(exc).__name__) from exc


def _inside(folder: Path, path: str) -> Path:
    """The full path, only when it is really in the folder: no .., no drive, no link on the way."""
    parts = path.split("/")
    if not path or "\\" in path or ":" in path or any(p in ("", ".", "..") for p in parts):
        raise UndoError("This path is not in the folder.")
    at = Path(folder)
    for part in parts:
        at = at / part
        if at.is_symlink() or getattr(os.path, "isjunction", lambda _p: False)(at):
            raise UndoError("This path leads through a link to another place. It is not touched.")
    return at
