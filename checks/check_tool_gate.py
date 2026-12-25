"""
Check: tool_gate
The gate in front of the tools of an MCP server (gate/in_front.py), for example the Windows tools: is it in place, and what did it see?

SKIP  - no gate stands in front of a server on this PC. It is optional, see gate/README.md.
PASS  - every guarded server can only be reached through its gate, and no call was let through that needed your yes.
WARN  - a guarded server can also be used without its gate; or, while the gate only watches, a call ran that needed your yes and had none from you. The card names both.

The tools for files, programs and the registry leave no command in Windows' own log, so this is the one place where they are seen.

Read-only. It reads the settings of the AI tools and the gate's own log (%USERPROFILE%\\EverydayAI\\gate\\tools-<day>.jsonl). What was typed into a window is never in that log, only how long it was.

Settings (config.json -> checks -> tool_gate): enabled, severity (HIGH), log_folder, hours (24).
"""
import os
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from ai_evidence import questions
from engine import CheckResult
from gate import allowed
from gate.hook import default_folder
from mcp_tools import servers

CHECK_ID = "tool_gate"
SHOWN = 6


def _now():
    return datetime.now().astimezone()


def guarded(found: list) -> tuple:
    """-> ({name of the server behind a gate: does the gate hold calls back?}, [servers that can be used beside their gate])"""
    gates = {}
    for s in found:
        if s.problem != servers.SWITCHED_OFF and any("in_front.py" in a for a in s.args):
            words = list(s.args)
            name = next((words[words.index(w) + 1] for w in ("--find", "--name") if w in words[:-1]), s.name)
            before = words[:words.index("--")] if "--" in words else words
            gates[name.lower()] = (name, "--hold" in before, tuple(words[words.index("--") + 1:]) if "--" in words else ())
    beside = [s for s in found if s.command and not s.problem and not any("in_front.py" in a for a in s.args)
              and any(n in (s.key.lower(), s.name.lower()) or (command and (s.command, *s.args) == command) for n, (_name, _holds, command) in gates.items())]
    return {name: holds for name, holds, _command in gates.values()}, beside


def _when(row) -> datetime | None:
    try:
        when = datetime.fromisoformat(row["ts"])
        return when if when.tzinfo else None
    except (KeyError, TypeError, ValueError):
        return None


def run(config: dict) -> CheckResult:
    cfg = config.get("checks", {}).get(CHECK_ID) or {}
    severity, hours, now = cfg.get("severity", "HIGH"), float(cfg.get("hours", 24)), _now()
    folder = Path(os.path.expandvars(cfg["log_folder"])) if cfg.get("log_folder") else default_folder()
    gates, beside = guarded(servers.find(config))
    rows = [r for r in allowed.calls(folder, now, 2 + int(hours // 24)) if (when := _when(r)) and now - timedelta(hours=hours) <= when]
    if not gates and not rows:
        return CheckResult(CHECK_ID, "SKIP", severity, "No gate stands in front of an MCP server (optional, see gate/README.md)")
    without = [r for r in rows if r.get("ran") is True and r.get("decision") in ("ask", "deny")]
    issues = [f"[!] {s.key} can also be used without its gate. Switch it off there" for s in beside]
    issues += [f"[~] {_when(r).astimezone():%Y-%m-%d %H:%M} {_line(r)}" for r in without[-SHOWN:]] + ([f"... and {len(without) - SHOWN} more before that"] if len(without) > SHOWN else [])
    notes = [f"{name}: the gate {'holds a call back until you say yes' if holds else 'only watches'}" for name, holds in gates.items()]
    count = Counter("held back" if r.get("ran") is not True else "allowed by you" if r.get("by") else "needed no yes" for r in rows if r not in without)
    notes += [f"{len(rows)} call(s) in the last {hours:g} hours" + "".join(f", {n} {what}" for what, n in sorted(count.items()))] if rows else ["No call in this time"]
    if issues:
        said = [f"{len(beside)} server(s) can be used without the gate"] if beside else []
        said += [f"{len(without)} call(s) ran without a yes from you"] if without else []
        return CheckResult(CHECK_ID, "WARN", severity, " and ".join(said), issues + notes,
                           remediation="If you know about a call, there is nothing to do: the line goes after a day. The gate holds such calls back when it is started with --hold (gate/README.md).")
    return CheckResult(CHECK_ID, "PASS", severity, f"The gate is in place: {', '.join(gates) or 'it was used in this time'}", notes)


def _line(r: dict) -> str:
    needs = r.get("needs")
    return f"{r.get('server')}, {r.get('tool')}: {questions.titles(needs) if isinstance(needs, list) and needs else r.get('why')}" + (f" (from {r['who']})" if r.get("who") else "")
