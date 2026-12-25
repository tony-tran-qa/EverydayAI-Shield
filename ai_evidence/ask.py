"""Ask the owner in Shield, not in the chat, and wait for his answer.

    python -m ai_evidence.ask --who "My chat" --covers service --scope "restart the demo" --why "it then uses the new version" --command-file restart.ps1 --wait 300

Shield shows him the question and exactly this command. When he signs it, the number of the approval is printed. Put it in the command, in a line of its own:  # approval A-0007
Exit code: 0 yes, 3 no, 4 no answer yet, 2 the question is not in order.
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

import approvals

from .linking import load_needs
from .questions import Questions

EVERY = 2.0                                           # seconds between two looks for the answer


def main(argv=None, questions=None, sleep=time.sleep) -> int:
    kinds = [i for i, *_rest in load_needs()]
    ap = argparse.ArgumentParser(prog="python -m ai_evidence.ask", description="Asks the owner in Shield. It allows nothing by itself.")
    ap.add_argument("--who", default="", help="the name in the who line of your commands")
    ap.add_argument("--covers", nargs="+", choices=kinds, default=[], metavar="KIND", help="one or more of: " + ", ".join(kinds))
    ap.add_argument("--scope", default="", help="which project, branch, folder or program")
    ap.add_argument("--why", default="", help="the reason, for the owner")
    ap.add_argument("--hours", type=float, default=1.0, help=f"how long the approval lasts (default 1, at most {approvals.MAX_HOURS})")
    ap.add_argument("--uses", type=int, default=1, help="how many actions it covers (default 1; 0: as many as the time allows)")
    ap.add_argument("--command-file", default="", help="a file with exactly the command that you will run; the approval then counts for it alone")
    ap.add_argument("--wait", type=float, default=0.0, metavar="SECONDS", help="how long to wait for the answer")
    ap.add_argument("--look", default="", metavar="ID", help="look for the answer to an earlier question")
    args = ap.parse_args(argv)
    questions = questions or Questions()
    one = args.look
    if not one:
        try:
            one = questions.ask(args.who, args.covers, args.scope, args.why, args.hours, args.uses, Path(args.command_file).read_text(encoding="utf-8-sig") if args.command_file else "")
        except (ValueError, OSError) as exc:
            print(f"Not asked: {exc}")
            return 2
        print(f"Asked, question {one}. Shield shows it to the owner. Nothing is allowed until he signs it.", flush=True)
    left = args.wait
    while (row := questions.answer(one)) is None and left > 0:
        sleep(EVERY)
        left -= EVERY
    if row is None:
        print(f"No answer yet. Look again with --look {one}. The question waits for an hour.")
        return 4
    if row["decision"] != "approved":
        print("The owner said no.")
        return 3
    print(f"{row['id']} approved, covers {', '.join(row['covers'])}, until {row['expires']}. Put this line in the command: # approval {row['id']}")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
