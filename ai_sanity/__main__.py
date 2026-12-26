"""Command line for the sanity-check engine. READ-ONLY over the data it checks.

Run from the folder that contains the ai_sanity folder (an app folder or the template).

    python -m ai_sanity selftest                    every signature's own fixtures, and the manifest
    python -m ai_sanity verify                      only the manifest (are the rule files the ones that were signed off?)
    python -m ai_sanity run <activity folder> [--out findings.json] [--allowlist allowlist.txt] [--max-files N]
    python -m ai_sanity manifest write              re-write MANIFEST.sha256 after a reviewed signature change

Exit code: 0 = ran and healthy, 1 = a problem (a broken rule, a changed rule file, a store that could not be read, a signature
with no input) or findings in `run`, 2 = bad usage. A finding never prints command text, only the signature, file, line and record id."""
from __future__ import annotations

import sys

from . import AI_SANITY_VERSION, manifest
from .loader import DEFAULT_FOLDER, load_signatures
from .runner import run_folder
from .selftest import run_all
from .sinks import JsonFileSink


def _option(args: list, name: str, default=None):
    if name in args:
        i = args.index(name)
        value = args[i + 1] if i + 1 < len(args) else None
        del args[i:i + 2]
        return value
    return default


def main(argv: list) -> int:
    args = list(argv[1:])
    command = args.pop(0) if args else ""
    if command == "manifest" and args == ["write"]:
        print(f"wrote {manifest.write(DEFAULT_FOLDER)}")
        return 0
    if command in ("selftest", "verify"):
        loaded = load_signatures(DEFAULT_FOLDER)
        print(f"ai_sanity {AI_SANITY_VERSION}: {len(loaded.signatures)} signature(s) loaded")
        for line in loaded.problems + loaded.integrity:
            print("  PROBLEM:", line)
        failures = run_all(loaded.signatures) if command == "selftest" else []
        for line in failures:
            print("  FIXTURE:", line)
        ok = not (loaded.problems or loaded.integrity or failures)
        print("RESULT:", "ok" if ok else "problems found")
        return 0 if ok else 1
    if command == "run":
        out, allow = _option(args, "--out"), _option(args, "--allowlist")
        max_files = int(_option(args, "--max-files", 7))
        if len(args) != 1:
            print(__doc__)
            return 2
        result = run_folder(args[0], allowlist_path=allow, max_files=max_files, sink=JsonFileSink(out) if out else None)
        print(f"rows read {result.rows_read} from {result.files_read} file(s); quarantined {result.quarantined}; capped {result.capped}")
        for o in result.outcomes:
            print(f"  {o.signature_id}: {o.state}, considered {o.considered}, skipped {o.skipped}, hits {o.hits}")
        for f in result.findings:
            ref = f.refs[0] if f.refs else {}
            print(f"  FINDING {f.signature_id} [{f.severity}/{f.confidence}] {ref.get('file', '?')}:{ref.get('line', '?')} {ref.get('record_id', '')}")
        print(f"suppressed by the allowlist: {len(result.suppressed)}; healthy: {result.healthy}")
        for line in result.load_problems + result.integrity + result.allowlist_problems + ([result.source_problem] if result.source_problem else []):
            print("  PROBLEM:", line)
        return 0 if result.healthy and not result.findings else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
