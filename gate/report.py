"""python -m gate.report [days]   what the gate saw, and what it would have stopped."""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

from .hook import default_folder


def summary(folder, days=7) -> str:
    rows = []
    for path in sorted(Path(folder).glob("gate-????-??-??.jsonl"))[-days:]:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                rows.append(row)
    if not rows:
        return "The gate has not seen any tool call yet."
    decisions = Counter(r.get("decision") for r in rows)
    out = [f"{len(rows)} tool call(s): {decisions['allow']} fine, {decisions['ask']} would ask, {decisions['deny']} would be refused."]
    rules = Counter(reason.split(":")[0] for r in rows for reason in r.get("reasons", []))
    out += [f"  {rule}: {n}" for rule, n in rules.most_common()]
    for r in [r for r in rows if r.get("decision") != "allow"][-20:]:
        out.append(f"{r.get('ts')}  {str(r.get('decision')).upper():4}  {r.get('tool')}  {'; '.join(r.get('reasons', []))}\n      {str(r.get('text', ''))[:160]!r}")
    return "\n".join(out)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print(summary(default_folder(), int(sys.argv[1]) if len(sys.argv) > 1 else 7))
