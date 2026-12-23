"""MANIFEST.sha256: the hash of every signature file, so a quietly edited, added or deleted rule file is noticed.

Format is the one `sha256sum` writes ("<64 hex>  <file name>"), one line per .toml file. This detects change; it does not stop a
person who can edit both the rules and the manifest (the manifest is evidence, not a lock). To also catch that, keep a copy of the
manifest hash somewhere the same account cannot write (a git commit is the simplest).
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

MANIFEST_NAME = "MANIFEST.sha256"


def normalized(raw: bytes) -> bytes:
    """The bytes that are hashed: CRLF line endings count as LF, so the same signature file has the same hash whether a checkout (git with
    autocrlf on Windows, a zip, an editor) wrote it with LF or CRLF. Any other change to the file still changes the hash."""
    return raw.replace(b"\r\n", b"\n")


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(normalized(raw)).hexdigest()


def sha256_of(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def build(folder) -> str:
    folder = Path(folder)
    return "".join(f"{sha256_of(p)}  {p.name}\n" for p in sorted(folder.glob("*.toml")))


def write(folder) -> Path:
    path = Path(folder) / MANIFEST_NAME
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(build(folder), encoding="utf-8", newline="\n")
    tmp.replace(path)
    return path


def read(folder) -> dict | None:
    path = Path(folder) / MANIFEST_NAME
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    entries = {}
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and len(parts[0]) == 64:
            entries[parts[1].lstrip("*")] = parts[0].lower()
    return entries


def verify(folder) -> list:
    """Problems found, as plain sentences. An empty list means every .toml file matches the manifest and none is missing or extra."""
    folder = Path(folder)
    listed = read(folder)
    if listed is None:
        return [f"{MANIFEST_NAME} is missing or unreadable"]
    present = {p.name: p for p in folder.glob("*.toml")}
    problems = []
    for name, digest in sorted(listed.items()):
        if name not in present:
            problems.append(f"{name} is in the manifest but the file is missing")
        elif sha256_of(present[name]) != digest:
            problems.append(f"{name} was changed since the manifest was written")
    for name in sorted(set(present) - set(listed)):
        problems.append(f"{name} is not in the manifest (added after it was written)")
    return problems


if __name__ == "__main__":                       # python -m ai_sanity.manifest write|verify [folder]
    action = sys.argv[1] if len(sys.argv) > 1 else "verify"
    target = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).with_name("signatures")
    if action == "write":
        print(f"wrote {write(target)}")
    else:
        found = verify(target)
        print("manifest OK" if not found else "\n".join(found))
        sys.exit(1 if found else 0)
