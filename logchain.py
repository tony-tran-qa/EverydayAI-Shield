"""Hash-chained day files, shared by EverydayAI-Handler (writes and checks them) and EverydayAI-Shield (reads and checks them).

One identical copy lives in each app and in the shared template; check_ui_drift.py compares them byte for byte.
Standard library only, no GUI, no logging, never reads or writes anything outside the folder it is given.

The idea. Each row of a day file is a JSON object. A writer adds a `chain` value to every row it stores:

    chain = sha256( previous row's chain value + "\\n" + this row's other fields as sorted compact JSON )

The first chained row of a file starts from an empty previous value, so each day file is its own chain and deleting an old file
never breaks a newer one. Rows stored before a writer used the chain have no `chain` value; they are "legacy" and are not breaks.
Next to the day files `chain-heads.json` remembers, per file, how many chained rows it held and the last value (so a cut-off
end is seen), and which breaks the user has accepted.

What it proves. Edited, removed, moved or hand-added rows, a cut-off end and a deleted day file show up. It is evidence, not a
lock: anything that can write the folder can recompute the chain and the heads file. It reports damage; it does not repair it
or say who did it.
"""
import hashlib
import json
import os
from pathlib import Path

LOGCHAIN_VERSION = "1.0.0"
HEADS_NAME = "chain-heads.json"
DEFAULT_PATTERN = "ai-activity-*.jsonl"
BREAKS_SHOWN = 5                  # breaks listed per file; the full count is in "open"

KINDS = {
    "changed": "this row, or a row before it, was edited, removed or moved",
    "no chain": "a row without a chain value after the chain had started",
    "unreadable": "this line is not readable data",
    "cut": "the end of the file was cut off or replaced",
}


# ---- the chain itself ---------------------------------------------------------------------------------------------------

def chain_value(prev, row):
    """Chain value of `row` after a row whose value was `prev` ('' for the first). The row's own `chain` key is ignored."""
    body = json.dumps({k: v for k, v in row.items() if k != "chain"}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256((prev + "\n" + body).encode("utf-8", "replace")).hexdigest()


def read_lines(path):
    """Every non-empty line of a day file as stored: [(row or None, line number, digest of the raw line)].
    `row` is None when the line is not a JSON object. A last line with no newline (a write cut short) is left out."""
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        return []
    lines = data.split(b"\n")
    if lines and lines[-1] != b"":
        lines.pop()
    out = []
    for n, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        try:
            row = json.loads(raw.decode("utf-8-sig"))
        except ValueError:
            row = None
        out.append((row if isinstance(row, dict) else None, n, hashlib.sha256(raw).hexdigest()[:16]))
    return out


def chains_of(rows):
    """The chain values of already parsed rows, in order, skipping rows that have none."""
    return [r["chain"] for r in rows if isinstance(r.get("chain"), str) and r["chain"]]


# ---- the heads file -----------------------------------------------------------------------------------------------------

def load_heads(folder):
    """{'files': {name: {'rows': n, 'head': value}}, 'accepted': {name: [break ids]}, 'damaged': bool}.
    A missing file is empty. A file that exists but cannot be read is empty with 'damaged' True: the caller decides what to do
    (a reader reports it; the writer keeps the file as .bad before starting a new one)."""
    path = Path(folder) / HEADS_NAME
    data, damaged = {}, False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        damaged = not isinstance(data, dict)
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        damaged = True
    data = data if isinstance(data, dict) else {}
    files, accepted = data.get("files"), data.get("accepted")
    return {"files": files if isinstance(files, dict) else {}, "accepted": accepted if isinstance(accepted, dict) else {}, "damaged": damaged}


def save_heads(folder, heads):
    path = Path(folder) / HEADS_NAME
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({"files": heads["files"], "accepted": heads["accepted"]}, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def is_cut(chains, head):
    """True when the last chain value this file was remembered to end with is no longer in it: the end was cut off or replaced.
    (A row removed from the middle leaves that value in place, so it is one 'changed' break, not also a cut.)"""
    value = head.get("head") if isinstance(head, dict) else None
    return bool(value) and value not in chains


def record_head(heads, name, chains):
    """Remember where a file's chain now ends. A file that is cut keeps its old head, so the cut stays visible until it is accepted."""
    if chains and not is_cut(chains, heads["files"].get(name)):
        heads["files"][name] = {"rows": len(chains), "head": chains[-1]}


def forget(heads, names):
    """Drop what is remembered about day files that were deleted on purpose (the writer's own clean-up)."""
    for name in names:
        heads["files"].pop(name, None)
        heads["accepted"].pop(name, None)


# ---- checking -----------------------------------------------------------------------------------------------------------

def _break(kind, row, ident):
    return {"id": f"{kind}:{ident}", "row": row, "kind": kind, "text": KINDS[kind]}


def scan_file(path, head=None):
    """Everything wrong in one day file, accepted or not: (found breaks, chained rows, legacy rows, last chain value).
    After a break the stored value is trusted for the next row, so one edit gives one break, not a cascade."""
    prev, started, legacy, chains, found = "", False, 0, [], []
    for row, n, digest in read_lines(path):
        if row is None:
            found.append(_break("unreadable", n, digest))
            continue
        value = row.get("chain")
        if not isinstance(value, str) or not value:
            if started:
                found.append(_break("no chain", n, digest))
            else:
                legacy += 1
            continue
        started = True
        if value != chain_value(prev, row):
            found.append(_break("changed", n, digest))
        prev = value
        chains.append(value)
    if is_cut(chains, head):
        found.append(_break("cut", len(chains) + 1, head["head"][:16]))     # keyed on what is missing, so it does not change as rows are added
    return found, len(chains), legacy, prev


def verify_file(path, head=None, accepted=()):
    """Check one day file. -> {'rows': chained rows, 'legacy': rows before the chain started, 'accepted': breaks the user accepted,
    'open': how many breaks are still to deal with, 'breaks': [{'id', 'row', 'kind', 'text'}] (the first BREAKS_SHOWN of them)}."""
    found, rows, legacy, _prev = scan_file(path, head)
    accepted = set(accepted)
    open_ = [b for b in found if b["id"] not in accepted]
    return {"rows": rows, "legacy": legacy, "accepted": len(found) - len(open_), "open": len(open_), "breaks": open_[:BREAKS_SHOWN]}


def check_folder(folder, pattern=DEFAULT_PATTERN, only=None):
    """Check the day files in `folder` (all of them, or the paths in `only`) against the heads file. Read-only.
    -> {'files': {name: verify_file result}, 'missing': [files named in the heads file that are gone], 'damaged': heads file unreadable}."""
    folder = Path(folder)
    heads = load_heads(folder)
    on_disk = {p.name for p in folder.glob(pattern)}
    paths = [Path(p) for p in only] if only is not None else sorted(folder.glob(pattern))
    files = {p.name: verify_file(p, heads["files"].get(p.name), heads["accepted"].get(p.name, ())) for p in paths}
    return {"files": files, "missing": sorted(n for n in heads["files"] if n not in on_disk), "damaged": heads["damaged"]}


def accept(folder, paths, only_ids=None):
    """The user accepts what is wrong in these day files: each break is remembered as accepted (a later, different edit is a new
    break) and a cut file is re-baselined to its present end. `only_ids` limits it to breaks the user was shown (a set of ids).
    Acceptances for breaks that no longer exist are dropped. Nothing in a day file changes. Returns how many breaks were accepted."""
    folder = Path(folder)
    heads = load_heads(folder)
    count, changed = 0, False
    for path in map(Path, paths):
        name = path.name
        found, rows, _legacy, prev = scan_file(path, heads["files"].get(name))
        done = set(heads["accepted"].get(name, ()))
        for b in found:
            if b["id"] in done or (only_ids is not None and b["id"] not in only_ids):
                continue
            if b["kind"] == "cut":
                if rows:
                    heads["files"][name] = {"rows": rows, "head": prev}
                else:
                    heads["files"].pop(name, None)
            else:
                done.add(b["id"])
            count += 1
        done &= {b["id"] for b in found}                   # an accepted break that no longer exists is forgotten
        if done != set(heads["accepted"].get(name, ())):
            changed = True
            if done:
                heads["accepted"][name] = sorted(done)
            else:
                heads["accepted"].pop(name, None)
    if changed or count:
        save_heads(folder, heads)
    return count
