"""python -m ai_evidence <project folder> [--days 30 | --from 2026-01-01 --to 2026-01-31]"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

import approvals
import config_layers
from gate.hook import default_folder as gate_folder

from . import activity, report, trust
from .inventory import Inventory
from .model import Period, Project

BASE_DIR = Path(__file__).resolve().parent.parent
ACTIVITY_DEFAULT = "%USERPROFILE%\\EverydayAI-Handler\\ai-activity"


def default_out(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("USERPROFILE") or env.get("HOME") or ".") / "EverydayAI" / "ai_evidence"


def activity_dir(config) -> str:
    checks = config.get("checks") or {}
    found = next((checks[c]["activity_dir"] for c in ("ai_activity_chain", "ai_sanity") if (checks.get(c) or {}).get("activity_dir")), ACTIVITY_DEFAULT)
    return os.path.expandvars(found)


def build(project, period, *, folder, gate, log, inventory, now) -> tuple:
    """-> (answers, fingerprints)"""
    counted = activity.tally(folder, project, period)
    trusted, prints = trust.trust_answer(folder, log, period, now.date())
    return [inventory.answer(), activity.answer(counted, activity.gate_counts(gate, period)),
            trust.approvals_answer(log, period, counted.in_project, now), trusted], prints


def parse(argv, today) -> tuple:
    ap = argparse.ArgumentParser(prog="python -m ai_evidence", description="Shows, from records on this PC, how AI was used in one project.")
    ap.add_argument("project", help="the project folder")
    ap.add_argument("--days", type=int, default=30, help="the last N days, today included (default 30)")
    ap.add_argument("--from", dest="first", type=date.fromisoformat, metavar="YYYY-MM-DD")
    ap.add_argument("--to", dest="last", type=date.fromisoformat, metavar="YYYY-MM-DD")
    ap.add_argument("--out", type=Path, default=None, help="where the report goes (default %%USERPROFILE%%\\EverydayAI\\ai_evidence)")
    args = ap.parse_args(argv)
    if not Path(args.project).is_dir():
        ap.error("the project folder was not found")
    if args.days < 1:
        ap.error("--days must be 1 or more")
    last = args.last or today
    try:
        return Project(Path(args.project).resolve()), Period(args.first or last - timedelta(days=args.days - 1), last), args.out or default_out()
    except ValueError as exc:
        ap.error(str(exc))


def main(argv=None) -> int:
    now = datetime.now().astimezone()
    project, period, out = parse(argv, now.date())
    try:
        config = config_layers.load(BASE_DIR / "config.json")
    except (OSError, ValueError) as exc:
        print(f"config.json could not be read ({type(exc).__name__}); the default folders are used.")
        config = {}
    answers, prints = build(project, period, folder=activity_dir(config), gate=gate_folder(), log=approvals.ApprovalLog(),
                            inventory=Inventory(project, config.get("mcp_paths") or ()), now=now)
    made = now.isoformat(sep=" ", timespec="minutes")
    path = report.save(out, project, period, report.page(project, period, answers, made), report.data(project, period, answers, prints, made))
    for a in answers:
        print(f"{a.number}. {a.question}  {a.result.upper()}\n   {a.summary}")
    print(f"Report: {path}")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
