"""Was the owner asked, and did the action then run? A second hook program, for the agent's PermissionRequest and PostToolUse events.

It writes one line per event to a local log and says nothing, so it can never answer a question or change what the agent does. The line
holds the event, what kind of action it is (kinds.toml), the session, the call's own number and a hash of the exact action. It never holds the command, the file or the result.

The question comes before the owner's answer, and the agent does not report the answer itself. Asked, and then run, is what shows a yes.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import logchain                                                                    # noqa: E402

EVENTS = {"PermissionRequest": "asked", "PostToolUse": "ran", "PostToolUseFailure": "ran"}            # a run that failed was still allowed to start
PATTERN = "answers-????-??-??.jsonl"
KEEP_DAYS = 365
MAX_INPUT = 20_000_000                   # a PostToolUse event carries the tool's whole result
LOCK_WAIT, LOCK_STALE = 2.0, 10.0


def action_hash(tool, tool_input) -> str:
    """The same action gives the same value in every event. For a command only the command counts, not its description or time limit."""
    exact = tool_input
    if isinstance(tool_input, dict) and isinstance(tool_input.get("command"), str):
        exact = tool_input["command"]
    return hashlib.sha256(json.dumps([tool, exact], sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace")).hexdigest()


def row_of(raw: str, now: datetime, folder=None):
    """The line for one event, or None when it is not one of ours."""
    try:
        call = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(call, dict) or str(call.get("hook_event_name")) not in EVENTS or not isinstance(call.get("tool_name"), str):
        return None
    event = EVENTS[call["hook_event_name"]]
    labels = {"kinds": _kinds(call, folder)} if event == "asked" else {}            # after the run a new file exists, so the label could differ
    return {"ts": now.isoformat(), "event": event, **labels, "tool": call["tool_name"], "session": call.get("session_id"),
            "id": call.get("tool_use_id"), "mode": call.get("permission_mode"), "action": action_hash(call["tool_name"], call.get("tool_input"))}


def _kinds(call, folder) -> list:
    try:
        from gate import kinds
        return kinds.kinds_of(call["tool_name"], call.get("tool_input"), kinds.load(local=Path(folder) / kinds.LOCAL_NAME if folder else None))
    except Exception:
        return ["unlabelled"]                # a question is logged even when its label cannot be worked out


def _lock(folder: Path):
    """One writer at a time: the agent can run several tools at once. None when the wait was too long."""
    lock, deadline = folder / "answers.lock", time.monotonic() + LOCK_WAIT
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
                return None
            time.sleep(0.02)


def write(folder: Path, row: dict, now: datetime) -> bool:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"answers-{now:%Y-%m-%d}.jsonl"
    lock = _lock(folder)
    if lock is None:
        return False
    try:
        if not path.exists():
            oldest = f"answers-{now - timedelta(days=KEEP_DAYS):%Y-%m-%d}.jsonl"
            for old in folder.glob(PATTERN):
                if old.name < oldest:
                    old.unlink(missing_ok=True)
        chains = logchain.chains_of(r for r, _n, _d in logchain.read_lines(path) if r)
        with open(path, "ab") as fh:
            fh.write((json.dumps({**row, "chain": logchain.chain_value(chains[-1] if chains else "", row)}, ensure_ascii=False) + "\n").encode("utf-8", "replace"))
        return True
    finally:
        lock.unlink(missing_ok=True)


def main() -> int:
    try:
        from gate.hook import default_folder
        now = datetime.now().astimezone()
        row = row_of(sys.stdin.buffer.read(MAX_INPUT).decode("utf-8-sig", "replace"), now, default_folder())
        if row:
            write(default_folder(), row, now)
    except Exception:
        pass                                 # nothing that goes wrong here may reach the agent
    return 0


if __name__ == "__main__":
    sys.exit(main())
