"""The gate's day files: one line per event, each tied to the line before it (logchain.py), so an edited, removed or added line shows.

Several hook programs can run at once, so there is one writer at a time for the whole folder. Where each file ends is remembered in
chain-heads.json. Only the end of a file is read to add a line; the file is read in full only when its end is not where it was left.
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta
from pathlib import Path

import logchain

PATTERN = "*-????-??-??.jsonl"
LOCK = "log.lock"
LOCK_WAIT, LOCK_STALE = 4.0, 3.0         # longer than a left-behind lock lives, so one is always taken over within the wait
KEEP_DAYS = 365
TAIL = 65536


def _lock(folder: Path):
    lock, deadline = folder / LOCK, time.monotonic() + LOCK_WAIT
    while True:
        try:
            os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
            return lock
        except (FileExistsError, PermissionError):
            try:
                if time.time() - lock.stat().st_mtime > LOCK_STALE:
                    lock.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            if time.monotonic() > deadline:
                return None
            time.sleep(0.02)


def _all_chains(path) -> list:
    return logchain.chains_of(r for r, _n, _d in logchain.read_lines(path) if r)


def _end(path: Path) -> tuple:
    """-> (last chain value or '', whether the file ends with a full line)."""
    try:
        with open(path, "rb") as fh:
            size = fh.seek(0, os.SEEK_END)
            fh.seek(max(0, size - TAIL))
            data = fh.read()
    except FileNotFoundError:
        return "", True
    for raw in reversed(data.split(b"\n")):                 # a first line that was cut in half is not JSON and is passed over
        try:
            row = json.loads(raw)
        except ValueError:
            continue
        if isinstance(row, dict) and isinstance(row.get("chain"), str) and row["chain"]:
            return row["chain"], data.endswith(b"\n")
    return (_all_chains(path) or [""])[-1] if size > TAIL else "", data.endswith(b"\n") or not data


def _heads(folder: Path, now: datetime) -> dict:
    heads = logchain.load_heads(folder)
    if heads["damaged"]:
        path = folder / logchain.HEADS_NAME
        os.replace(path, path.with_name(f"{path.name}.bad-{now:%Y%m%d-%H%M%S}"))
    return heads


def _clean_up(folder: Path, kind: str, now: datetime, heads: dict):
    oldest = f"{kind}-{now - timedelta(days=KEEP_DAYS):%Y-%m-%d}.jsonl"
    for old in folder.glob(f"{kind}-????-??-??.jsonl"):
        if old.name < oldest:
            old.unlink(missing_ok=True)
            logchain.forget(heads, [old.name])


def _line(row: dict) -> bytes:
    return (json.dumps(row, ensure_ascii=False) + "\n").encode("utf-8", "replace")


def _add(path: Path, data: bytes):
    with open(path, "ab", buffering=0) as fh:                    # one write per line, so two programs never mix their lines
        fh.write(data)


def append(folder, kind: str, row: dict, now: datetime, always=False) -> bool:
    """Add one line to <kind>-<day>.jsonl. False when another program held the folder too long: the line is then left out, or with
    `always` written without a chain value (the check reports it: better a line to explain than one that is missing)."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{kind}-{now:%Y-%m-%d}.jsonl"
    lock = _lock(folder)
    if lock is None:
        if always:
            _add(path, _line(row))
        return False
    try:
        heads = _heads(folder, now)
        if not path.exists():
            _clean_up(folder, kind, now, heads)
        last, whole = _end(path)
        value = logchain.chain_value(last, row)
        known = heads["files"].get(path.name)
        cut = bool(known) and known.get("head") != last and logchain.is_cut(_all_chains(path), known)
        _add(path, (b"" if whole else b"\n") + _line({**row, "chain": value}))
        if not cut:                                              # a cut end stays visible: the old end is still the remembered one
            heads["files"][path.name] = {"rows": (known["rows"] if known else len(_all_chains(path)) - 1) + 1, "head": value}
        logchain.save_heads(folder, heads)
        return True
    finally:
        lock.unlink(missing_ok=True)


def problems(folder, names=None) -> dict:
    """{id: text} of what is wrong in the day files. `names` limits it to some files; a file that is gone is reported when it is one of them."""
    folder = Path(folder)
    paths = [p for p in sorted(folder.glob(PATTERN)) if names is None or p.name in names]
    report = logchain.check_folder(folder, PATTERN, only=paths)
    out = {f"{name}:{b['id']}": f"{name}, line {b['row']}: {b['text']}" for name, r in sorted(report["files"].items()) for b in r["breaks"]}
    out |= {f"{name}:gone": f"{name} is gone" for name in report["missing"] if names is None or name in names}
    if report["damaged"]:
        out["heads"] = f"{logchain.HEADS_NAME} cannot be read, so a cut-off end would not be seen"
    return out
