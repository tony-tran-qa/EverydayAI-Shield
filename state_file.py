"""The small files in which the Shield remembers things: written whole or not at all, and a damaged one is kept.

    place(text)          the path that a setting names; a relative one starts in the program's own folder
    read(path, shape)    shape(the JSON in it); None when there is no such file
    write(path, data)    the data as JSON
    save(path, content)  text or bytes

What is written with `write` is what you decided or what Shield has to remember, so the running Shield watches it (own_files.py): a change that something else made is told on a card.

A file that cannot be understood is renamed (name.bad-date) and counts as none, so nothing that you decided is written over. One that cannot be read right now
(another program holds it) is something else: that is an OSError, and the file stays as it is.
"""
import contextlib
import json
import os
import threading
from datetime import datetime
from pathlib import Path

import own_files

ROOT = Path(__file__).resolve().parent


def place(text) -> Path:
    path = Path(os.path.expandvars(str(text)).replace("\\", os.sep))
    return path if path.is_absolute() else ROOT / path


def set_aside(path) -> Path:
    """Rename a damaged file. One that was set aside before is never written over."""
    path = Path(path)
    name, n = f"{path.name}.bad-{datetime.now():%Y%m%d-%H%M%S}", 0
    while (kept := path.with_name(name + (f"-{n}" if n else ""))).exists():
        n += 1
    os.replace(path, kept)
    return kept


def read(path, shape):
    """`shape` turns the JSON into what the caller works with; it may fail with the usual errors for data of another form."""
    try:
        return shape(json.loads(Path(path).read_text(encoding="utf-8")))
    except FileNotFoundError:
        return None
    except (ValueError, KeyError, TypeError, AttributeError, IndexError):
        set_aside(path)
        return None


def save(path, content, watched: bool = False) -> Path:
    """The content reaches the disk before it takes the place of the old one: a crash or a full disk leaves the old file. OSError when it cannot be written.
    Text gets the line ends of the system, as with write_text."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_name(f"{path.name}.{os.getpid()}-{threading.get_ident()}.tmp")
    data = content if isinstance(content, bytes) else content.replace("\n", os.linesep).encode("utf-8", "replace")
    try:
        with open(new, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        with own_files.writing(path, data) if watched else contextlib.nullcontext():
            os.replace(new, path)
    except OSError:
        new.unlink(missing_ok=True)
        raise
    return path


def write(path, data, **how) -> Path:
    return save(path, json.dumps(data, **{"indent": 1, "ensure_ascii": False, **how}), watched=True)
