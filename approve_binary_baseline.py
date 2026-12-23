"""
Approve (or re-approve) the baseline used by the ai_binary_signatures check.

This is the ONLY thing that writes baseline/binary_baseline.json. The scan never does. Run it after you installed or updated
node, python, git, claude ... yourself, or when you first set the check up:

    python approve_binary_baseline.py            # shows what will be recorded, asks to confirm
    python approve_binary_baseline.py --dry-run  # show only
    python approve_binary_baseline.py --yes      # no prompt

Only watched programs that Windows reports as validly signed (status Valid) are recorded. A program that is unsigned, not trusted or
altered is listed and left out: approving it would turn a warning into a silence.
"""

import argparse
import importlib.util
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))


def _load_check():
    spec = importlib.util.spec_from_file_location("check_ai_binary_signatures", BASE_DIR / "checks" / "check_ai_binary_signatures.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(argv=None, check=None, ask=input) -> int:
    ap = argparse.ArgumentParser(description="Approve the baseline of programs AI tools rely on.")
    ap.add_argument("--config", default=str(BASE_DIR / "config.json"))
    ap.add_argument("--dry-run", action="store_true", help="show what would be recorded, write nothing")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    args = ap.parse_args(argv)

    from engine import load_config
    config = load_config(Path(args.config))
    check = check or _load_check()
    own = config.setdefault("checks", {}).setdefault(check.CHECK_ID, {})
    own["max_cache_age_seconds"] = 0                      # approve what is on disk now, not a remembered answer
    cfg, results, cands = check.gather(config)
    if results is None:
        print("Windows could not be asked to verify the programs; nothing recorded.")
        return 1
    baseline = check.build_baseline(results)
    print(f"Baseline file: {check.baseline_path(config)}")
    for r in results:
        if r["origin"] != "watch":
            continue
        entry = check.baseline_entry(r)
        if r["path"] in baseline["programs"]:
            print(f"  + {r['path']}: {entry['signer'] or '(no signer name)'}, version {entry['version'] or '?'}, sha256 {entry['sha256'][:16]}...")
        else:
            print(f"  - left out: {r['path']} (status {r.get('status')})")
    if not baseline["programs"]:
        print("Nothing to approve: no watched program is validly signed.")
        return 1
    if args.dry_run:
        return 0
    if not args.yes and ask("Write this baseline? [y/N] ").strip().lower() != "y":
        print("Cancelled; baseline unchanged.")
        return 1
    print(f"Baseline written: {check.write_baseline(config, baseline)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
