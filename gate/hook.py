"""The hook program. The agent starts it before each tool call and gives it the call as JSON on standard input.

Watching is the default: it writes one line to the local log and says nothing, so the agent carries on as if the gate were not there. It
blocks only when the owner has approved that (approvals.py, action "gate_block_commands"). In watching mode no failure here can stop the agent.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import approvals                                                                    # noqa: E402
from gate.answers import action_hash                                               # noqa: E402
from gate.engine import judge, load_rules, texts                                   # noqa: E402
from gate.registry import AgeLookup                                                # noqa: E402

APP = "EverydayAI-Shield"
KEEP_DAYS = 365
MAX_INPUT = 2_000_000
SHOWN = 400
CHANGES_FILES = ("Write", "Edit", "MultiEdit", "NotebookEdit")
_SECRET = re.compile(r"\b(?:sk-[\w-]{8,}|gh[pousr]_\w{16,}|github_pat_\w{16,}|xox[abprs]-[\w-]{8,}|npm_\w{16,}|AKIA[0-9A-Z]{12,}|AIza[\w-]{20,}|eyJ[\w-]{10,}\.[\w.-]+)"
                     r"|(?i:(password|passwd|pwd|token|secret|api[_-]?key|authorization|bearer)(\s*[=:]\s*|\s+)(?:bearer\s+)?[\"']?[^\s\"']{4,})")


def default_folder(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("USERPROFILE") or env.get("HOME") or ".") / "EverydayAI" / "gate"


def mask(text: str) -> str:
    return _SECRET.sub(lambda m: f"{m.group(1)}=***" if m.group(1) else "***", text)


def facts(call: dict, folder=None) -> dict:
    """What ties this line to the agent's later events and to an approval: numbers, a hash, and which kinds of action need a yes."""
    try:
        from ai_evidence import linking
        from gate import kinds
        tool_input = call.get("tool_input")
        text = texts(tool_input)
        work = text["command"] or (f"set-content {text['path']}" if call.get("tool_name") in CHANGES_FILES else "")
        return {"id": call.get("tool_use_id"), "cwd": call.get("cwd"), "action": action_hash(call.get("tool_name"), tool_input),
                "needs": linking.needs_of(work, linking.load_needs()), "tags": linking.tags_of(work),
                "kinds": kinds.kinds_of(call.get("tool_name"), tool_input, kinds.load(local=Path(folder) / kinds.LOCAL_NAME if folder else None))}
    except Exception:
        return {}


def log_line(folder: Path, row: dict, now: datetime):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"gate-{now:%Y-%m-%d}.jsonl"
    if not path.exists():
        oldest = f"gate-{now - timedelta(days=KEEP_DAYS):%Y-%m-%d}.jsonl"
        for old in folder.glob("gate-????-??-??.jsonl"):
            if old.name < oldest:
                old.unlink(missing_ok=True)
    with open(path, "ab", buffering=0) as fh:                                       # one write per line, so two agents do not mix their lines
        fh.write((json.dumps(row, ensure_ascii=False) + "\n").encode("utf-8", "replace"))


def run(raw: str, folder=None, log=None, lookup=None, now=None) -> str:
    """What to print: '' (no opinion) or the answer that asks or denies."""
    started, now = time.perf_counter(), now or datetime.now().astimezone()
    folder, log = Path(folder or default_folder()), log or approvals.ApprovalLog()
    blocking = log.allows(APP, "gate_block_commands")
    call = {}
    try:
        call = json.loads(raw)
        look = (lookup or AgeLookup(folder / "package-dates.json")).look if log.allows(APP, "look_up_package_age") else None
        verdict = judge(call["tool_name"], call.get("tool_input"), load_rules(), look)
        decision, reasons, notes = verdict.decision, [f"{i}: {t}" for i, t in verdict.reasons], verdict.notes
    except Exception as exc:
        decision, reasons, notes = "ask", [f"The gate could not judge this call ({type(exc).__name__})"], []
    call = call if isinstance(call, dict) else {}
    text = texts(call.get("tool_input"))
    shown = text["command"] or text["path"]
    try:
        log_line(folder, {"ts": now.isoformat(timespec="seconds"), "tool": call.get("tool_name"), "decision": decision, "blocking": blocking,
                          "reasons": [mask(r) for r in reasons], "notes": [mask(n) for n in notes], "text": mask(shown)[:SHOWN],
                          "text_sha256": hashlib.sha256(shown.encode("utf-8", "replace")).hexdigest() if shown else "",
                          "session": call.get("session_id"), **facts(call, folder), "ms": round((time.perf_counter() - started) * 1000)}, now)
    except OSError:
        pass
    if not blocking or decision == "allow":
        return ""
    return json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                              "permissionDecisionReason": "EverydayAI-Shield gate: " + "; ".join(reasons)}})


def main() -> int:
    try:
        answer = run(sys.stdin.buffer.read(MAX_INPUT).decode("utf-8-sig", "replace"))
        if answer:
            print(answer)
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
