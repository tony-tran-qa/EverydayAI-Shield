"""The approvals log: every permission the owner gives or takes back for an EverydayAI program, kept on this PC.

A program that needs a permission asks this module, not its own settings. No valid row means no permission, and so does a log that was
edited, cut short or cannot be read. Rows are only added. They are hash-chained (logchain.py), so a change by hand shows up.

One file for all EverydayAI programs, outside every project folder: %USERPROFILE%\\EverydayAI\\approvals\\approvals.jsonl. It is never sent
anywhere and never deleted by a program.

    log = ApprovalLog()
    log.record("EverydayAI-Shield", "example_action", "approved", scope="...", conditions="...")
    if log.allows("EverydayAI-Shield", "example_action"): ...

A row with lasts="limited" has a number (A-0001), names the kinds of action it covers, and ends at a set time. It is evidence for a report
(ai_evidence). It never grants anything to a program either: `allows` reads standing rows only.

A row with lasts="review" is the owner's own check of a numbered row in Shield's window: confirmed ("yes, I said that") or disputed. The
newest one counts. It grants nothing; a disputed approval is no evidence any more.

A row with lasts="session" documents a permission given for one work session. It is kept as a record and never grants anything to a program.

    python approvals.py            list the rows and check the chain
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

import logchain

FILE_NAME = "approvals.jsonl"
DECISIONS = ("approved", "denied", "revoked")
LASTS = ("standing", "session")
REVIEWS = ("confirmed", "disputed")
TEXT_LIMIT = 1000
LOCK_WAIT, LOCK_STALE = 3.0, 30.0
MAX_HOURS = 24                      # a limited approval never lasts longer; give a new one
_ID = re.compile(r"A-(\d{4,})")


def default_folder(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("USERPROFILE") or env.get("HOME") or ".") / "EverydayAI" / "approvals"


class ApprovalLog:
    def __init__(self, folder=None, clock=lambda: datetime.now().astimezone()):
        self.folder = Path(folder) if folder else default_folder()
        self.path = self.folder / FILE_NAME
        self._clock = clock

    # ---- reading

    def problem(self) -> str:
        """'' when the log can be trusted, else one sentence."""
        try:
            heads = logchain.load_heads(self.folder)
            if heads["damaged"]:
                return "the approvals log's own check file cannot be read"
            head = heads["files"].get(FILE_NAME)
            if head and not self.path.exists():
                return "the approvals log is missing"
            found, _rows, legacy, _last = logchain.scan_file(self.path, head)
        except OSError as exc:
            return f"the approvals log cannot be read ({type(exc).__name__})"
        return "the approvals log was changed outside the program" if found or legacy else ""

    def rows(self) -> list:
        return [row for row, _n, _d in logchain.read_lines(self.path) if row is not None]

    def allows(self, app, action) -> bool:
        """True only when the newest standing row for this program and action says approved, has not expired, and the log is intact."""
        if self.problem():
            return False
        last = next((r for r in reversed(self.rows()) if r.get("app") == app and r.get("action") == action and r.get("lasts") == "standing"), None)
        if last is None or last.get("decision") != "approved":
            return False
        if not last.get("expires"):
            return True
        try:
            return self._clock() < datetime.fromisoformat(last["expires"]).astimezone()
        except (TypeError, ValueError):
            return False                                    # an expiry that cannot be read is not "never"

    # ---- writing

    def record(self, app, action, decision, *, scope, lasts="standing", conditions="", expires="", asked="", source="") -> dict:
        """Add one row and return it. Raises ValueError for a bad row and RuntimeError when the log is damaged: nothing is written then."""
        if decision not in DECISIONS or lasts not in LASTS:
            raise ValueError("decision or lasts is not one of the allowed words")
        if not (str(app).strip() and str(action).strip() and str(scope).strip()):
            raise ValueError("app, action and scope are required")
        if expires:
            datetime.fromisoformat(expires)
        return self._add(lambda _rows, now: {
            "ts": now.isoformat(timespec="seconds"), "app": app, "action": action, "decision": decision, "lasts": lasts, "scope": scope[:TEXT_LIMIT],
            "conditions": conditions[:TEXT_LIMIT], "expires": expires, "asked": asked[:TEXT_LIMIT], "source": source[:TEXT_LIMIT]})

    def give(self, words, covers, scope, hours, *, uses=0, app="AI assistant", decision="approved", more=None) -> dict:
        """Write down what the owner said about one piece of work: his own words, the kinds of action covered, and when it ends.

        The one who was allowed to act writes this row, so its strength is "reported": weaker than an answer a program saw itself.
        `uses` limits how many actions it covers; 0 means as many as the time allows. `more`: the question that he answered in Shield, and the
        SHA-256 of the one command it is for (ai_evidence/questions.py)."""
        if not (str(words).strip() and str(scope).strip()) or not covers:
            raise ValueError("the owner's words, the scope and what it covers are required")
        if decision not in ("approved", "denied"):
            raise ValueError("decision must be approved or denied")
        if not 0 < hours <= MAX_HOURS:
            raise ValueError(f"hours must be more than 0 and at most {MAX_HOURS}")
        if uses < 0:
            raise ValueError("uses cannot be negative")
        return self._add(lambda rows, now: {
            "ts": now.isoformat(timespec="seconds"), "id": next_id(rows), "app": app, "action": "work", "decision": decision, "lasts": "limited",
            "strength": "reported", "covers": sorted(set(covers)), "scope": scope[:TEXT_LIMIT], "words": words[:TEXT_LIMIT],
            "expires": (now + timedelta(hours=hours)).isoformat(timespec="seconds"), "uses": int(uses), **(more or {})})

    def take_back(self, approval_id, words="") -> dict:
        """The owner ends a limited approval. What it covered before this moment stays covered."""
        def row(rows, now):
            given = next((r for r in rows if r.get("id") == approval_id), None)
            if given is None:
                raise ValueError(f"there is no approval {approval_id}")
            return {"ts": now.isoformat(timespec="seconds"), "id": approval_id, "app": given.get("app"), "action": given.get("action"), "decision": "revoked",
                    "lasts": "limited", "scope": given.get("scope"), "words": words[:TEXT_LIMIT]}
        return self._add(row)

    def review(self, approval_id, decision) -> dict:
        """The owner checked a limited approval that someone wrote down for him."""
        if decision not in REVIEWS:
            raise ValueError("a review is confirmed or disputed")

        def row(rows, now):
            given = next((r for r in rows if r.get("id") == approval_id and r.get("lasts") == "limited"), None)
            if given is None:
                raise ValueError(f"there is no approval {approval_id}")
            return {"ts": now.isoformat(timespec="seconds"), "id": approval_id, "app": given.get("app"), "action": given.get("action"), "decision": decision,
                    "lasts": "review", "scope": given.get("scope"), "source": "Shield window"}
        return self._add(row)

    def _add(self, build) -> dict:
        """Add the row that build(rows, now) returns. Raises RuntimeError when the log is damaged: nothing is written then."""
        self.folder.mkdir(parents=True, exist_ok=True)
        lock = self._lock()
        try:
            problem = self.problem()
            if problem:
                raise RuntimeError(f"not recorded: {problem}")
            rows = self.rows()
            chains = logchain.chains_of(rows)
            row = build(rows, self._clock())
            row["chain"] = logchain.chain_value(chains[-1] if chains else "", row)
            with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            heads = logchain.load_heads(self.folder)
            logchain.record_head(heads, FILE_NAME, [*chains, row["chain"]])
            logchain.save_heads(self.folder, heads)
            return row
        finally:
            lock.unlink(missing_ok=True)

    def _lock(self) -> Path:
        """One writer at a time, across programs. A lock left behind by a crash is taken over after half a minute."""
        lock, deadline = self.folder / (FILE_NAME + ".lock"), time.monotonic() + LOCK_WAIT
        while True:
            try:
                os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
                return lock
            except (FileExistsError, PermissionError):
                try:
                    if time.time() - lock.stat().st_mtime > LOCK_STALE:
                        lock.unlink(missing_ok=True)
                        continue
                except OSError:
                    pass
                if time.monotonic() > deadline:
                    raise RuntimeError("not recorded: another program is writing the approvals log")
                time.sleep(0.05)


def reviews(rows) -> dict:
    """{approval number: "confirmed" or "disputed"}; the newest review of each counts."""
    return {r["id"]: r.get("decision") for r in rows if r.get("lasts") == "review" and r.get("id")}


def next_id(rows) -> str:
    return f"A-{max((int(m[1]) for r in rows if (m := _ID.fullmatch(str(r.get('id'))))), default=0) + 1:04}"


def listing(log) -> str:
    lines = [f"{r.get('ts')}  {str(r.get('decision')).upper():8}  {r.get('app')}  {r.get('id') or r.get('action')}  [{r.get('lasts')}]\n    scope: {r.get('scope')}"
             + (f"\n    covers: {', '.join(r['covers'])}" if r.get("covers") else "")
             + (f"\n    conditions: {r['conditions']}" if r.get("conditions") else "") + (f"\n    expires: {r['expires']}" if r.get("expires") else "")
             for r in log.rows()]
    return "\n".join([*lines, f"{len(lines)} row(s). " + (f"PROBLEM: {log.problem()}" if log.problem() else "Log intact.")])


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print(listing(ApprovalLog()))
