"""python -m bulletins                 look at the bulletins and write a check for each weakness that applies here (downloads public lists)
python -m bulletins list            the checks there are
python -m bulletins add ...         a check of your own, from a news item or a forum:
        python -m bulletins add --program "7-Zip" --below 26.01 --title "Opening an archive can run code" --link https://...
        python -m bulletins add --python requests --version 2.40.0 --title "Malicious release" --urgent
        python -m bulletins add --file "%APPDATA%\\evil\\*.js" --title "Left by a stealer" --urgent
        python -m bulletins add --port 11434 --title "Should be closed"
        python -m bulletins add --setting "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Example|Start" --good 4 --title "The bulletin says: switch this service off"
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
from datetime import datetime
from pathlib import Path

from . import inventory, research, rules

DONE = "Done: "


def lockfiles(config=None) -> list:
    """The npm lock files of the MCP projects Shield knows from its settings."""
    if config is None:
        from engine import load_config
        config = load_config(Path(__file__).resolve().parent.parent / "config.json")
    out = []
    for root in config.get("mcp_project_roots", []):
        folder = Path(os.path.expandvars(root))
        if folder.is_dir():
            out += [c / rel for c in sorted(folder.iterdir()) if (c / ".mcp.json").is_file() for rel in ("package-lock.json", "node_modules/.package-lock.json") if (c / rel).is_file()]
    return out


def own(args) -> rules.Rule:
    kind = next(k for k in rules.KINDS if getattr(args, k, None))
    name = str(getattr(args, kind))
    name = inventory.python_name(name) if kind == "python" else name
    ranges = ({"from": args.start or "", "below": args.below or "", "upto": args.upto or ""},) if args.below or args.upto else ()
    mark = hashlib.sha256(repr((kind, name, args.title)).encode()).hexdigest()[:8]
    close = args.close or {"program": f"Update {name}" + (f" to {args.below} or newer." if args.below else "."), "python": f"Update or remove {name}.", "npm": f"Update or remove {name}.",
                           "file": "Find out where the file came from. Do not open it.", "port": f"Find the program that listens on port {name} and close it.",
                           "setting": f"Set {name.replace('|', ', value ')} to {' or '.join(args.good or ())}."}[kind]
    return rules.make(id=f"own:{mark}", kind=kind, name=name, title=args.title, close=close, ranges=ranges, versions=tuple(args.version or ()), good=tuple(args.good or ()), missing=args.missing, urgent=args.urgent, state="on",
                      links=tuple(args.link or ()), source=rules.OWN, found=datetime.now().astimezone().isoformat(timespec="minutes"))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m bulletins", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="do")
    sub.add_parser("list")
    sub.add_parser("auto", help="the same look, started by Shield itself (look_every_days)")
    a = sub.add_parser("add")
    what = a.add_mutually_exclusive_group(required=True)
    for kind in ("program", "python", "npm", "file", "setting"):
        what.add_argument(f"--{kind}")
    what.add_argument("--port", type=int)
    a.add_argument("--title", required=True)
    a.add_argument("--from", dest="start")
    a.add_argument("--below", help="the first version that is safe")
    a.add_argument("--upto", help="the last version that is affected")
    a.add_argument("--version", action="append", help="exactly this version; may be repeated")
    a.add_argument("--good", action="append", help="a value the setting may have; may be repeated")
    a.add_argument("--missing", choices=rules.MISSING, default="wrong", help="what it means when the setting is not there")
    a.add_argument("--close", help="what to do about it")
    a.add_argument("--link", action="append")
    a.add_argument("--urgent", action="store_true", help="used in attacks, or malicious: FAIL instead of WARN")
    args = p.parse_args(argv)
    store = rules.Store()
    try:
        if args.do == "add":
            rule, have = own(args), store.load()
            if any(r.id == rule.id for r in have):
                print("This check is there already.")
                return 1
            store.save([*have, rule])
            print(f"{DONE}the check is on. The next scan looks for it.")
        elif args.do == "list":
            for r in store.load():
                print(f"{r.state:8} {'FAIL' if r.urgent else 'WARN'}  {r.source:9} {r.title}")
        else:
            got = research.look(inventory.Inventory(lockfiles()), say=lambda t: print(t, flush=True), by_itself=args.do == "auto")
            if got.get("offline"):
                print(f"{DONE}no source could be reached, so nothing was changed.")
                return 0
            for title, lines in (("Compared", got["seen"]), ("NOT LOOKED AT", got["missed"]), ("Look at these yourself", got["unsure"])):
                for line in lines:
                    print(f"{title}: {line}")
            print(DONE + (f"{got['found']} published weakness(es) concern this PC" + (f", {got['urgent']} of them used in attacks: update these first" if got["urgent"] else "") + ". The card says what to do."
                          if got["found"] else "nothing published in these lists concerns this PC."))
    except rules.RuleError as exc:
        print(f"Not done: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
