"""Findings history: remembers WARN, WARN-RISK, FAIL and ERROR results after a later scan passes.

One row per finding, written only when something changes. Columns suit a later move to SQLite. Local data, never committed."""
import csv
import io
import re
import threading
from datetime import datetime, timedelta
from pathlib import Path

import state_file

FIELDS = ["id", "check_id", "status", "severity", "message", "detail", "first_seen", "cleared", "reviewed"]
REVIEWABLE = ("WARN", "WARN-RISK")   # what Ack-All may mark as seen at any time; a FAIL or ERROR only when it is over
TRACKED = ("FAIL", "ERROR", "WARN", "WARN-RISK")   # WARN-RISK: an accepted risk that shows up still gets a Reviewed button
KEEP_DAYS = 30
MAX_ROWS = 5000
STAMP = "%Y-%m-%d %H:%M:%S"


# line prefixes the checks use to mark a problem (None = the result's own status) or a warning
MARKERS = {"\u26a0": None, "[!]": None, "\u26a1": "WARN", "[~]": "WARN", "[WARN]": "WARN"}


def can_be_seen_together(row) -> bool:
    """May Ack-All mark this row as seen? A warning always; a FAIL or ERROR only after a later look found it gone."""
    return row["status"] in REVIEWABLE or bool(row["cleared"])


def identity(status, text):
    """Identity of a finding. Process ids change between runs, so they are ignored."""
    return status, re.sub(r"(?i)\bpid\b[ =:#]*\d+", "pid", text)


def findings(result) -> dict:
    """Each separate finding in a result, keyed by identity: (status, text)."""
    if result.status not in TRACKED:
        return {}
    found = {}
    for line in (" ".join(str(d).split())[:300] for d in result.details):
        for marker, status in MARKERS.items():
            if line.startswith(marker):
                status = status or result.status
                found[identity(status, line)] = (status, line)
    if not found:
        text = " ".join(result.message.split())[:300]
        found[(result.status, re.sub(r"\d+", "#", text))] = (result.status, text)
    return found


def _row_key(row):
    if any(row["detail"].startswith(m) for m in MARKERS):
        return identity(row["status"], row["detail"])
    return row["status"], re.sub(r"\d+", "#", row["detail"])


class History:
    def __init__(self, path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self.rows = self._load()

    def _load(self) -> list[dict]:
        if not self.path.is_file():
            return []
        try:
            with open(self.path, newline="", encoding="utf-8-sig") as fh:
                reader = csv.DictReader(fh)
                if "check_id" not in (reader.fieldnames or []):
                    raise ValueError("not a history file")
                return [{k: row.get(k) or "" for k in FIELDS} for row in reader]
        except (ValueError, csv.Error, UnicodeDecodeError):
            state_file.set_aside(self.path)
            return []

    def _save(self, now):
        cutoff = (now - timedelta(days=KEEP_DAYS)).strftime(STAMP)
        self.rows = [r for r in self.rows if not (r["reviewed"] and r["first_seen"] < cutoff)][-MAX_ROWS:]
        text = io.StringIO(newline="")
        w = csv.DictWriter(text, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(self.rows)
        state_file.save(self.path, text.getvalue().encode("utf-8-sig", "replace"))

    def record(self, results, now=None):
        """Open a row for each new finding; stamp it cleared when it is no longer reported."""
        now = now or datetime.now()
        stamp = now.strftime(STAMP)
        with self._lock:
            self.rows = self._load()  # the app and the service share the file
            changed = []
            for res in results:
                if res.status == "SKIP":
                    continue
                found = findings(res)
                open_rows = [r for r in self.rows if r["check_id"] == res.check_id and not r["cleared"]]
                # a check that errored could not look, so it does not clear what was found before
                if res.status != "ERROR":
                    for row in open_rows:
                        if _row_key(row) not in found:
                            row["cleared"] = stamp
                            changed.append(f"{res.check_id}: {row['status']} cleared")
                known = {_row_key(r) for r in open_rows}
                for key, (status, text) in found.items():
                    if key in known:
                        continue
                    next_id = max((int(r["id"]) for r in self.rows if r["id"].isdigit()), default=0) + 1
                    self.rows.append({"id": str(next_id), "check_id": res.check_id, "status": status, "severity": res.severity,
                                      "message": res.message[:200], "detail": text, "first_seen": stamp,
                                      "cleared": "", "reviewed": ""})
                    changed.append(f"{res.check_id}: {status} recorded")
            if changed:
                self._save(now)
            return changed

    def unreviewed(self, check_id=None) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.rows if not r["reviewed"] and check_id in (None, r["check_id"])]

    def review(self, check_id, now=None):
        now = now or datetime.now()
        with self._lock:
            self.rows = self._load()
            for r in self.rows:
                if r["check_id"] == check_id and not r["reviewed"]:
                    r["reviewed"] = now.strftime(STAMP)
            self._save(now)

    def review_rows(self, numbers, now=None) -> int:
        """Mark these rows reviewed, when they are still ones that may be marked together. Reviewing only marks a finding as seen; it never changes an accepted-risk file. Returns how many."""
        now = now or datetime.now()
        with self._lock:
            self.rows = self._load()
            count = 0
            for r in self.rows:
                if r["id"] in numbers and not r["reviewed"] and can_be_seen_together(r):
                    r["reviewed"] = now.strftime(STAMP)
                    count += 1
            if count:
                self._save(now)
            return count


def summary(rows, shown=3) -> str:
    """Text for a check card: counts, then the newest findings from that check's unreviewed rows."""
    if not rows:
        return ""
    names = {"FAIL": "failed", "ERROR": "errored", "WARN": "warned", "WARN-RISK": "accepted risk"}
    counts = ", ".join(f"{names[s]} {n}\u00d7" for s in TRACKED if (n := sum(r["status"] == s for r in rows)))
    lines = [f"Since you reviewed: {counts}"]
    for r in reversed(rows[-shown:]):
        state = f"cleared {r['cleared'][11:16]}" if r["cleared"] else "still active"
        lines.append(f"\u2022 {r['first_seen'][5:16]} ({state}): {r['detail'] or r['message']}")
    if len(rows) > shown:
        lines.append(f"+{len(rows) - shown} older in history/findings_history.csv")
    return "\n".join(lines)
