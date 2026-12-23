"""Run the fixtures that every signature carries. A signature whose own fixtures fail is broken, whatever it was meant to catch."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .records import from_row
from .rules import build_rule

BASE = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def rows_to_records(rows: list):
    """Fixture rows -> records. A row may omit ts (one second apart from the previous), record_id and the optional fields."""
    out = []
    for i, row in enumerate(rows):
        data = {"ts": (BASE + timedelta(seconds=i)).isoformat(), "record_id": f"fx-{i}", **row}
        record, reason = from_row(data, "fixture", i + 1)
        if record is None:
            raise ValueError(f"fixture row {i + 1} is not a valid record: {reason}")
        out.append(record)
    return out


def run_fixtures(signature) -> list:
    """Failures as sentences; empty when every fixture behaves as declared."""
    failures = []
    rule = build_rule(signature, signature.fixture_context)
    for test in signature.tests:
        try:
            records = rows_to_records(test["rows"])
            hits = len(rule.evaluate(records).findings)
        except Exception as exc:         # a fixture must never crash the run; it is reported as a failure
            failures.append(f"{signature.id} '{test['name']}': {type(exc).__name__}: {exc}")
            continue
        if test["expect"] == "hit" and hits == 0:
            failures.append(f"{signature.id} '{test['name']}': expected a hit, got none")
        elif test["expect"] == "clean" and hits:
            failures.append(f"{signature.id} '{test['name']}': expected clean, got {hits} hit(s)")
    return failures


def run_all(signatures) -> list:
    return [f for sig in signatures for f in run_fixtures(sig)]
