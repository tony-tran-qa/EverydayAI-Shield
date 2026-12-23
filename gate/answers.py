"""Was the owner asked, and did the action then run? A second hook program, for the agent's PermissionRequest and PostToolUse events.

It writes one line per event to a local log and says nothing, so it can never answer a question or change what the agent does. The line
holds the event, what kind of action it is (kinds.toml), the session, the call's own number and a hash of the exact action. It never holds the command, the file or the result.

The question comes before the owner's answer, and the agent does not report the answer itself. Asked, and then run, is what shows a yes.
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gate import chained                                                           # noqa: E402

EVENTS = {"PermissionRequest": "asked", "PostToolUse": "ran", "PostToolUseFailure": "ran"}            # a run that failed was still allowed to start
MAX_INPUT = 20_000_000                   # a PostToolUse event carries the tool's whole result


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


def main() -> int:
    try:
        from gate.hook import default_folder
        now = datetime.now().astimezone()
        row = row_of(sys.stdin.buffer.read(MAX_INPUT).decode("utf-8-sig", "replace"), now, default_folder())
        if row:
            chained.append(default_folder(), "answers", row, now)
    except Exception:
        pass                                 # nothing that goes wrong here may reach the agent
    return 0


if __name__ == "__main__":
    sys.exit(main())
