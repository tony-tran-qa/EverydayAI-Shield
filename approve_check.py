"""Approve a check file you added or changed yourself. Shield does not load it before that.

    python approve_check.py                      list the files that are waiting, change nothing
    python approve_check.py check_mine.py        show the file's facts, ask, and approve exactly this content
    python approve_check.py --remove check_mine.py    take the approval back

It needs a person: it asks in the terminal and has no option to skip the question. The approval goes in the approvals log (approvals.py).
Then press Reload All Checks in the Configure tab.
"""
from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

import check_trust as trust

CHECKS = Path(__file__).with_name("checks")


def first_line(raw: bytes) -> str:
    """The first line of the file's own description. The file is only read, never run."""
    try:
        return (ast.get_docstring(ast.parse(raw)) or "").strip().splitlines()[0][:120]
    except (SyntaxError, ValueError, IndexError):
        return "(no description)"


def main(argv=None, folder=CHECKS, log=None, ask=input, person=lambda: sys.stdin.isatty()) -> int:
    ap = argparse.ArgumentParser(description="Approve a check file you added or changed yourself.")
    ap.add_argument("name", nargs="?", help="file name in the checks folder")
    ap.add_argument("--remove", action="store_true", help="take the approval back")
    args = ap.parse_args(argv)
    gate = trust.CheckTrust(folder, log)
    files = {c.name.lower(): c for c in gate.scan() if c.state != trust.MISSING}
    if not args.name:
        waiting = [c for c in files.values() if c.state not in trust.MAY_RUN]
        print("\n".join(f"{c.state:8} {c.name}  {first_line(c.raw)}" for c in waiting) or "Nothing is waiting for approval.")
        return 0
    item = files.get(args.name.lower())
    if item is None:
        print(f"There is no {args.name} in {folder}")
        return 1
    if args.remove:
        if item.state != trust.APPROVED:
            print(f"{item.name} has no approval to take back ({item.state})")
            return 1
    elif item.state in trust.MAY_RUN:
        print(f"{item.name} may run already ({item.state})")
        return 0
    if not person():
        print("This needs a person at the terminal. Nothing was changed.")
        return 1
    print(f"{item.name}  ({item.state}, {len(item.raw)} bytes)\n  {first_line(item.raw)}\n  sha256 {item.digest}")
    question = "Take the approval back? [y/N] " if args.remove else "This file will run with your rights at every scan. Did you read it, and approve it? [y/N] "
    if ask(question).strip().lower() != "y":
        print("Cancelled, nothing was changed.")
        return 1
    try:
        gate._log.record(trust.APP, trust.action_for(item.name, item.digest), "revoked" if args.remove else "approved",
                         scope=f"Load checks/{item.name} with this content", asked=question.strip(), source="approve_check.py")
    except (RuntimeError, OSError) as exc:
        print(f"Not saved: {exc}")
        return 1
    print("Saved. Now press Reload All Checks in the Configure tab.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
