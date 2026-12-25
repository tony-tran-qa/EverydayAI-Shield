"""python -m ai_evidence <project folder> [--days 30 | --from 2026-01-01 --to 2026-01-31] [--name code.exe="VS Code"]"""
from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from datetime import date, datetime, timedelta
from pathlib import Path

import approvals
import chat_permits
import config_layers
from gate.hook import default_folder as gate_folder

from . import activity, linking, moves, origin, prompts, report, trend, trust
from .inventory import Inventory
from .model import Period, Project
from .reach import POWERFUL, Reach
from .storage import Storage

BASE_DIR = Path(__file__).resolve().parent.parent
NAMES = "names.json"
ACTIVITY_DEFAULT = "%USERPROFILE%\\EverydayAI-Handler\\ai-activity"


def default_out(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("USERPROFILE") or env.get("HOME") or ".") / "EverydayAI" / "ai_evidence"


def activity_dir(config) -> str:
    checks = config.get("checks") or {}
    found = next((checks[c]["activity_dir"] for c in ("ai_activity_chain", "ai_sanity") if (checks.get(c) or {}).get("activity_dir")), ACTIVITY_DEFAULT)
    return os.path.expandvars(found)


def powerful(config) -> tuple:
    """The same names the check mcp_injection_exposure looks for."""
    own = (config.get("checks") or {}).get("mcp_injection_exposure") or {}
    listed = own.get("high_privilege_patterns")
    return tuple(listed) if isinstance(listed, list) and listed else POWERFUL


def build(project, period, *, folder, gate, log, inventory, now, names=None, strong=POWERFUL) -> tuple:
    """-> (answers, fingerprints, measures, days)"""
    counted = activity.tally(folder, project, period, names, signed_ahead=_signed_ahead())
    asked = prompts.read(gate, project, period)
    counted.work.actions += asked.actions
    topics = {d: Counter(c) for d, c in counted.work.topics.items()}
    for day, found in asked.labelled:
        topics.setdefault(day, Counter()).update(k for k in found if k in linking.TOPICS)
    trusted, extra = trust.trust_answer(folder, log, period, now.date(), gate)
    silent = activity.silent_days(counted, activity.commit_days(project.folder), {date.fromisoformat(d) for d in extra["days"]})
    days = {d: {**counted.days.get(d, {}), "chained": extra["days"].get(d, (0, 0))[0], "unchained": extra["days"].get(d, (0, 0))[1], **topics.get(d, {})}
            for d in sorted({*counted.days, *extra["days"], *topics})}
    answers = [inventory.answer(), activity.answer(counted, activity.gate_counts(gate, period), silent),
            trust.approvals_answer(log, period, counted.work, now, asked), moves.left_answer(counted, asked), Reach(inventory, strong).answer(),
            moves.libraries_answer(counted), trusted, Storage(inventory).answer()]
    for action in counted.work.actions:
        day = days[action.day]
        day["needed"], day["approved"] = day.get("needed", 0) + 1, day.get("approved", 0) + (not action.state)
    return answers, extra["prints"], trend.measure(days, len(silent), extra["missing"]), days


def parse(argv, today) -> tuple:
    ap = argparse.ArgumentParser(prog="python -m ai_evidence", description="Shows, from records on this PC, how AI was used in one project.")
    ap.add_argument("project", help="the project folder")
    ap.add_argument("--days", type=int, default=30, help="the last N days, today included (default 30)")
    ap.add_argument("--from", dest="first", type=date.fromisoformat, metavar="YYYY-MM-DD")
    ap.add_argument("--to", dest="last", type=date.fromisoformat, metavar="YYYY-MM-DD")
    ap.add_argument("--out", type=Path, default=None, help="where the report goes (default %%USERPROFILE%%\\EverydayAI\\ai_evidence)")
    ap.add_argument("--name", metavar="PROGRAM=NAME", help="teach the report who a program is, for example code.exe=\"VS Code\"")
    args = ap.parse_args(argv)
    if not Path(args.project).is_dir():
        ap.error("the project folder was not found")
    if args.days < 1:
        ap.error("--days must be 1 or more")
    last = args.last or today
    try:
        return Project(Path(args.project).resolve()), Period(args.first or last - timedelta(days=args.days - 1), last), args.out or default_out(), args.name
    except ValueError as exc:
        ap.error(str(exc))


def _signed_ahead():
    """What the owner signed ahead for a chat counts as his signature."""
    permits, needs = chat_permits.Chats().permits(), linking.load_needs()
    return lambda command, when: chat_permits.covered(command, when, permits, needs)


def main(argv=None) -> int:
    now = datetime.now().astimezone()
    project, period, out, name = parse(argv, now.date())
    known = out / NAMES
    try:
        if name:
            origin.teach(known, *(name.split("=", 1) if "=" in name else (name, "")), now.date())
        names = origin.read_names(known)
    except (OSError, ValueError) as exc:
        print(f"The taught names could not be used: {exc}")
        return 2
    try:
        config = config_layers.load(BASE_DIR / "config.json")
    except (OSError, ValueError) as exc:
        print(f"config.json could not be read ({type(exc).__name__}); the default folders are used.")
        config = {}
    answers, prints, measures, days = build(project, period, folder=activity_dir(config), gate=gate_folder(), log=approvals.ApprovalLog(),
                            inventory=Inventory(project, config.get("mcp_paths") or ()), now=now, names=names, strong=powerful(config))
    made = now.isoformat(sep=" ", timespec="minutes")
    earlier, problem = trend.read(out, project.name)
    shown = {"tables": trend.tables(earlier, measures, days, made), "notes": trend.notes(earlier, problem, period, made)}
    path = report.save(out, project, period, report.page(project, period, answers, made, shown), report.data(project, period, answers, prints, made, shown))
    trend.add(out, project.name, period, measures, days, made)
    for a in answers:
        print(f"{a.number}. {a.question}  {a.result.upper()}\n   {a.summary}")
    for label, then, current in shown["tables"][0]["rows"]:
        print(f"Trend: {label}: {then} -> {current}")
    print(f"Report: {path}")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
