"""The first scan, without a window and measured: python -m first_setup.first_scan. It prints one line of JSON.

Only the name of a check, its answer and its time are told, and the text of an error. What a check found is not: that stands in Shield itself.
"""
import json
import logging
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def scan(root=ROOT, registry=None):
    from engine import CheckRegistry, load_config
    log = logging.getLogger("first_scan")
    log.addHandler(logging.NullHandler())
    log.propagate = False
    started = last = time.time()
    seconds = {}

    def on_result(results, _total):
        nonlocal last
        seconds[results[-1].check_id], last = round(time.time() - last, 1), time.time()
    registry = registry or CheckRegistry(root / "checks", load_config(root / "config.json"), log)
    results = registry.run_all(on_result)
    rows = [{"check": r.check_id, "status": r.status, "seconds": seconds.get(r.check_id, round(time.time() - last, 1)), **({"problem": f"{r.message} {' '.join(r.details[:2])}"[:400]} if r.status == "ERROR" else
             {"not_seen": r.message[:200]} if "ot fully checked" in r.message else {})} for r in results]
    return {"seconds": round(time.time() - started, 1), "checks": rows}


def in_words(found):
    count = {}
    for row in found["checks"]:
        count[row["status"]] = count.get(row["status"], 0) + 1
    named = [("PASS", "fine"), ("SKIP", "not needed on this PC, or switched off"), ("WARN", "to look at"), ("WARN-RISK", "known risks"), ("FAIL", "to repair"), ("ERROR", "could not run")]
    return str(len(found["checks"])) + " checks in " + str(found["seconds"]) + " seconds: " + ", ".join(str(count[s]) + " " + words for s, words in named if s in count)


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    print(json.dumps(scan()))
