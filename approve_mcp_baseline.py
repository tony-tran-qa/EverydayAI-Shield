"""
Approve (or re-approve) the MCP baseline used by the mcp_baseline_drift check.

This is the ONLY thing that writes baseline/mcp_baseline.json. The scan never does.
Run it after you have reviewed the servers/versions listed, for example after an intentional
upgrade of an approved, pinned package:

    python approve_mcp_baseline.py            # shows what will be recorded, asks to confirm
    python approve_mcp_baseline.py --dry-run  # show only
    python approve_mcp_baseline.py --yes      # no prompt
"""

import argparse
import importlib.util
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))


def _load_check():
    spec = importlib.util.spec_from_file_location(
        "check_mcp_baseline_drift", BASE_DIR / "checks" / "check_mcp_baseline_drift.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Approve the MCP baseline (dependency drift reference).")
    ap.add_argument("--config", default=str(BASE_DIR / "config.json"))
    ap.add_argument("--dry-run", action="store_true", help="show what would be recorded, write nothing")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    args = ap.parse_args(argv)

    from engine import load_config
    config = load_config(Path(args.config))
    check = _load_check()
    baseline, skipped = check.build_baseline(config)
    path = check.baseline_path(config)

    print(f"Baseline file: {path}")
    for key, snap in sorted(baseline["servers"].items()):
        state = "" if snap["resolved"] else "  (package not found locally - no dependency data)"
        print(f"  + {key}: {snap['package']}@{snap['version']}, {len(snap['dependencies'])} dependencies{state}")
        for dk, d in sorted(snap["dependencies"].items()):
            hook = "  [install script]" if d.get("install_script") else ""
            print(f"      {dk}@{d['version']}{hook}")
    for s in skipped:
        print(f"  - skipped: {s}")

    if not baseline["servers"]:
        print("Nothing to approve: no approved, exactly pinned npm MCP servers were found.")
        return 1
    if args.dry_run:
        return 0
    if not args.yes and input("Write this baseline? [y/N] ").strip().lower() != "y":
        print("Cancelled; baseline unchanged.")
        return 1
    print(f"Baseline written: {check.write_baseline(config, baseline)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
