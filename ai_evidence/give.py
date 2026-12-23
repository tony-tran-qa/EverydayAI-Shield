"""Write down an approval the owner gave in a chat, and print its number.

    python -m ai_evidence.give --words "Push without asking for 90 minutes" --covers push --scope "EverydayAI-Shield, branch main" --hours 1.5
    python -m ai_evidence.give --take-back A-0007 --words "stop"

Then put the number in the command as a comment:  # approval A-0007
"""
from __future__ import annotations

import argparse
import sys

import approvals

from .linking import load_needs


def main(argv=None, log=None) -> int:
    kinds = [i for i, *_rest in load_needs()]
    ap = argparse.ArgumentParser(prog="python -m ai_evidence.give", description="Writes down an approval the owner gave.")
    ap.add_argument("--words", default="", help="what the owner said, word for word")
    ap.add_argument("--covers", nargs="+", choices=kinds, default=[], metavar="KIND", help="one or more of: " + ", ".join(kinds))
    ap.add_argument("--scope", default="", help="which project, branch, folder or program")
    ap.add_argument("--hours", type=float, default=1.0, help=f"how long it lasts (default 1, at most {approvals.MAX_HOURS})")
    ap.add_argument("--uses", type=int, default=0, help="how many actions it covers (default: as many as the time allows)")
    ap.add_argument("--denied", action="store_true", help="the owner said no")
    ap.add_argument("--take-back", metavar="NUMBER", help="the owner ends this approval")
    args = ap.parse_args(argv)
    log = log or approvals.ApprovalLog()
    try:
        row = (log.take_back(args.take_back, args.words) if args.take_back else
               log.give(args.words, args.covers, args.scope, args.hours, uses=args.uses, decision="denied" if args.denied else "approved"))
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Nothing was written: {exc}")
        return 2
    print(f"{row['id']} {row['decision']}" + (f", covers {', '.join(row['covers'])}, until {row['expires']}" if row.get("covers") else ""))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
