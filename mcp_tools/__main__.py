"""python -m mcp_tools                     the MCP servers on this PC, and what is known about their tools (starts nothing)
python -m mcp_tools ask <server> ...    start these servers one after another, ask for their tools, and end them
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from . import ask, pins, servers

DONE = "Done: "


def main(argv=None, config=None) -> int:
    p = argparse.ArgumentParser(prog="python -m mcp_tools", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="do")
    sub.add_parser("ask").add_argument("server", nargs="+")
    args = p.parse_args(argv)
    if config is None:
        from engine import load_config
        config = load_config(Path(__file__).resolve().parent.parent / "config.json")
    here, store = {s.key: s for s in servers.find(config)}, pins.Store()
    try:
        known = store.load()
        if args.do != "ask":
            for key, s in here.items():
                k = known.get(key)
                print(f"{key} | " + (s.problem or (f"{len(k.seen)} tools, asked {k.asked[:16]}, {len(pins.changes(key, k))} change(s) to look at" if k and k.asked else "not asked yet")))
            return 0
        good = 0
        for key in args.server:
            if key not in here:
                print(f"{key}: not set up here")
                continue
            print(f"Looking at {key}...", flush=True)
            try:
                pins.remember(known, here[key], ask.ask(here[key]), now=datetime.now().astimezone().isoformat(timespec="seconds"))
                good += 1
                print(f"{key}: {len(known[key].seen)} tools, {len(pins.changes(key, known[key]))} change(s) to look at")
            except (ask.AskError, ValueError) as exc:
                text = str(exc) if isinstance(exc, ask.AskError) else "its list cannot be used: " + str(exc)
                pins.remember(known, here[key], problem=text)
                print(f"{key}: no list: {text}")
            store.save(known)                  # after each server, so a later one cannot cost an answer
        print(f"{DONE}{good} of {len(args.server)} server(s) answered.")
        return 0
    except pins.PinError as exc:
        print(f"Not done: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
