"""Turns pip-audit-ignore.txt into pip-audit arguments.

    python audit_ignore.py            prints one argument per line:  --ignore-vuln, <ID>, --ignore-vuln, <ID> ...
    $ignore = @(python audit_ignore.py); pip-audit -r requirements.txt @ignore        (what CI does)

An entry is "<ID>[, <ID>...] | <review by YYYY-MM-DD> | <reason>". Only entries whose review-by date has not passed are passed on, so an
exception that was never revisited stops hiding the finding by itself. A malformed file is an error (exit 2), never an empty list.
Standard library only. The same parse() is used by tests/core/test_audit_ignore.py.
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path

DEFAULT_FILE = Path(__file__).resolve().parent / "pip-audit-ignore.txt"
MIN_REASON = 40                    # characters; "ok" is not a reason
VULN_ID = re.compile(r"CVE-\d{4}-\d{4,}|GHSA(?:-[a-z0-9]{4}){3}|PYSEC-\d{4}-\d+")


class IgnoreFileError(ValueError):
    """The ignore file is malformed; the message names the line."""


@dataclass(frozen=True)
class Entry:
    ids: tuple
    review_by: date
    reason: str
    line: int


def parse(text: str) -> list:
    entries = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|", 2)]
        if len(parts) != 3:
            raise IgnoreFileError(f"line {n}: expected '<ID>[, <ID>] | <review by YYYY-MM-DD> | <reason>'")
        ids = tuple(i.strip() for i in parts[0].split(",") if i.strip())
        bad = [i for i in ids if not VULN_ID.fullmatch(i)]
        if not ids or bad:
            raise IgnoreFileError(f"line {n}: not a CVE-, GHSA- or PYSEC- id: {', '.join(bad) or '(none given)'}")
        try:
            review_by = date.fromisoformat(parts[1])
        except ValueError:
            raise IgnoreFileError(f"line {n}: review-by date '{parts[1]}' is not YYYY-MM-DD") from None
        if len(parts[2]) < MIN_REASON:
            raise IgnoreFileError(f"line {n}: the reason is shorter than {MIN_REASON} characters")
        entries.append(Entry(ids, review_by, parts[2], n))
    return entries


def load(path: Path = DEFAULT_FILE) -> list:
    return parse(Path(path).read_text(encoding="utf-8"))


def expired(entries, today: date) -> list:
    return [e for e in entries if e.review_by < today]


def pip_audit_args(entries, today: date) -> list:
    """['--ignore-vuln', id, ...] for every id of every entry that has not expired."""
    return [arg for e in entries if e.review_by >= today for i in e.ids for arg in ("--ignore-vuln", i)]


def main(argv=None, today: date = None, path: Path = DEFAULT_FILE) -> int:
    today = today or date.today()
    try:
        entries = load(path)
    except (OSError, IgnoreFileError) as exc:
        print(f"{Path(path).name}: {exc}", file=sys.stderr)
        return 2
    for e in expired(entries, today):
        print(f"{Path(path).name} line {e.line}: {', '.join(e.ids)} expired on {e.review_by}; no longer ignored", file=sys.stderr)
    print("\n".join(pip_audit_args(entries, today)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
