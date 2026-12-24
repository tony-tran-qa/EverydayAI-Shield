"""
Check: ai_sanity
Runs the AI/LLM sanity-check signatures (the `ai_sanity` package) over the AI Activity log that EverydayAI-Handler keeps, and
reports what they find: an AI tool starting a tunnel, a fetched script piped into a shell, an assistant's MCP config rewritten,
security tooling switched off, a log source gone quiet while the rest kept writing, and so on. The signatures are data files
(`ai_sanity\\signatures\\Snn.toml`); this module only runs them and turns the result into a CheckResult.

FAIL - a finding with severity high (for example a tunnel or Sysmon uninstall nobody has accepted), or a signature file that no longer
       matches the manifest (the rules were changed after they were signed off).
WARN - only medium/low findings, or the run could not look at everything ("NOT FULLY CHECKED": a signature had no rows from its input
       source, stored rows did not fit the record layout, the allowlist was unreadable).
PASS - every signature ran and none found anything (accepted findings are counted, not hidden).
SKIP - the AI Activity folder does not exist or has no day files (set `activity_dir`, see below).
ERROR - the engine could not run (the package is missing or raised); the reason is in the message.

Each finding is its own line in the details, starting with [!] (high) or [~] (other), so the findings history keeps one row per
finding and clears it when it stops appearing. Repeats of one command are grouped into one line (with a count on the line below),
so a command that runs 50 times a day is one finding, not 50. Findings point at a day file, row and record id; they never contain
command text. Accept a finding in the Handler (AI Activity tab, Run sanity check, "Accept this command..."): the accepted line
is stored in the Handler's allowlist, which this check reads (read-only) and applies on its next run.

Read-only. It opens the newest `max_files` day files and the allowlist and writes nothing. A run over an unchanged folder is not repeated:
the result is kept until a day file or the allowlist changes, or `max_cache_age_seconds` pass.
A PASS means "none of the signatures matched what the log says". The hash-chain check (ai_activity_chain) watches the log itself.

Settings (config.json -> checks -> ai_sanity): enabled, severity (default HIGH, used when nothing more specific applies),
activity_dir (default %USERPROFILE%\\EverydayAI-Handler\\ai-activity, the Handler's own default), allowlist_file (default
%USERPROFILE%\\EverydayAI-Handler\\ai-sanity\\allowlist.txt, the Handler's), max_files (default 3 days), max_cache_age_seconds (default 900,
0 = run every scan).
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import review
from engine import CheckResult

CHECK_ID = "ai_sanity"
RUN_LAST = True                                       # slow: the quick checks are shown first
DEFAULTS = {
    "activity_dir": "%USERPROFILE%\\EverydayAI-Handler\\ai-activity",
    "allowlist_file": "%USERPROFILE%\\EverydayAI-Handler\\ai-sanity\\allowlist.txt",
    "max_files": 3,
    "max_cache_age_seconds": 900,
}
SHOWN = 15                                                  # finding groups listed in the details
SEVERITY = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
RANK = {"high": 0, "medium": 1, "low": 2}
HOW_TO_ACCEPT = ("Press Check and accept on this card: it shows each command with its full text. If the command is yours, type a reason and accept it; the "
                 "next scan leaves it out. If it is not yours, treat it as a real event. (EverydayAI-Handler offers the same and uses the same list.)")
HOW_TO_RESTORE = ("The rule files in ai_sanity\\signatures no longer match MANIFEST.sha256. Apps carry an unchanged copy of the package: restore "
                  "the folder from git or from the template, or if the change was a reviewed signature update, copy the whole updated package.")

_cache = {"key": None, "at": 0.0, "result": None}


def _cfg(config: dict) -> dict:
    return {**DEFAULTS, **config.get("checks", {}).get(CHECK_ID, {})}


def _groups(findings, runner) -> list:
    """Findings grouped by (signature, command hash): one entry each with the oldest hit (a stable line), the count and the newest time."""
    grouped: dict = {}
    for f in runner.ordered(findings):
        ref = f.refs[0] if f.refs else {}
        grouped.setdefault((f.signature_id, ref.get("sha1") or ref.get("record_id", "")), []).append(f)
    out = []
    for hits in grouped.values():
        times = [(h.refs[0].get("ts", "") if h.refs else "") for h in hits]
        oldest = hits[times.index(min(times))]
        out.append({"finding": oldest, "count": len(hits), "newest": max(times)})
    out.sort(key=lambda g: g["newest"], reverse=True)         # two stable sorts: newest first, then by severity
    out.sort(key=lambda g: RANK.get(g["finding"].severity, 9))
    return out


def _line(group: dict) -> list:
    f = group["finding"]
    ref = f.refs[0] if f.refs else {}
    marker = "[!]" if f.severity == "high" else "[~]"
    lines = [f"{marker} {f.signature_id} [{f.severity}/{f.confidence}] {f.title} - {ref.get('file', '?')} row {ref.get('line', '?')} "
             f"(record {ref.get('record_id', '?')}, {ref.get('ts', '?')})"]
    if group["count"] > 1:
        lines.append(f"      {f.signature_id}: {group['count']} hit(s) of the same command, newest {group['newest']}")
    return lines


def build_result(result, default_severity: str = "HIGH") -> CheckResult:
    """Turn one engine RunResult into a CheckResult. Pure: no file is read."""
    from ai_sanity import runner
    findings = list(result.findings)
    problems = runner.problems(result)
    groups = _groups(findings, runner)
    high = sum(1 for f in findings if f.severity == "high")
    integrity = bool(result.integrity)
    ran = sum(1 for o in result.outcomes if o.state == "ok")
    tail = [f"{ran} of {len(result.outcomes)} signature(s) ran on {result.rows_read} row(s) from {result.files_read} file(s)"]
    if result.suppressed:
        counts: dict = {}
        for f in result.suppressed:
            counts[f.signature_id] = counts.get(f.signature_id, 0) + 1
        tail.append("accepted by the allowlist: " + ", ".join(f"{sig} x{n}" for sig, n in sorted(counts.items())))
    if result.capped:
        tail.append("the newest rows were read up to the row cap; older rows were left out")

    details = []
    for g in groups[:SHOWN]:
        details += _line(g)
    if len(groups) > SHOWN:
        details.append(f"... and {len(groups) - SHOWN} more finding group(s); the Handler's Run sanity check lists them all")
    for p in problems:
        details.append(f"{'[!]' if p.startswith('rule file:') else '[~]'} not fully checked: {p}")
    details += tail

    top = min((RANK.get(f.severity, 9) for f in findings), default=None)
    severity = next((v for k, v in SEVERITY.items() if RANK[k] == top), default_severity)
    remediation = " ".join(part for part in (HOW_TO_ACCEPT if findings else "", HOW_TO_RESTORE if integrity else "") if part)
    if high or integrity:
        status = "FAIL"
    elif findings or problems:
        status = "WARN"
    else:
        status = "PASS"
    if findings:
        message = f"AI sanity check: {len(findings)} finding(s) in {len(groups)} group(s)" + (f", {high} high" if high else "")
    elif integrity:
        message = "AI sanity check: a signature file no longer matches the manifest"
    elif problems:
        message = f"AI sanity check: NOT FULLY CHECKED ({len(problems)} problem(s))"
    else:
        message = f"AI sanity check: no findings ({ran} signature(s) ran on {result.rows_read} row(s))"
    if findings and problems:
        message += f"; NOT FULLY CHECKED ({len(problems)} problem(s))"
    return CheckResult(CHECK_ID, status, severity if status != "PASS" else default_severity, message, details,
                       remediation=remediation if status != "PASS" else "")


def _result_for(cfg: dict, folder: Path, allowlist: Path, runner):
    """The engine result for this folder: the kept one when nothing changed, a new run otherwise."""
    max_files = max(1, int(cfg["max_files"]))
    max_age = float(cfg["max_cache_age_seconds"])
    key = runner.folder_fingerprint(folder, allowlist, max_files)
    if max_age > 0 and _cache["key"] == key and _cache["result"] is not None and time.monotonic() - _cache["at"] < max_age:
        return _cache["result"]
    result = runner.run_folder(folder, allowlist_path=allowlist, max_files=max_files)
    _cache.update(key=key, at=time.monotonic(), result=result)
    return result


def review_items(config: dict) -> list:
    """What the check and accept window shows: one item per command of the last scan."""
    from ai_sanity import runner
    from ai_sanity.loader import load_signatures
    if _cache["result"] is None:
        raise review.ReviewError("There is no scan result yet. Press Scan Now first.")
    return review.command_items(_groups(list(_cache["result"].findings), runner), os.path.expandvars(_cfg(config)["activity_dir"]), load_signatures().signatures)


def review_accept(config: dict, item, reason: str) -> bool:
    return review.accept_command(os.path.expandvars(_cfg(config)["allowlist_file"]), item, reason)


def run(config: dict) -> CheckResult:
    cfg = _cfg(config)
    severity = config.get("checks", {}).get(CHECK_ID, {}).get("severity", "HIGH")
    folder = Path(os.path.expandvars(cfg["activity_dir"]))
    allowlist = Path(os.path.expandvars(cfg["allowlist_file"]))
    try:
        from ai_sanity import runner
        from ai_sanity.sources import DEFAULT_PATTERN
    except ImportError as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"The ai_sanity package is missing or damaged ({exc}); copy it from the template again")
    try:
        if not folder.is_dir() or not any(folder.glob(DEFAULT_PATTERN)):
            return CheckResult(CHECK_ID, "SKIP", severity,
                               f"No AI Activity day files in {folder}; set checks.{CHECK_ID}.activity_dir in config.json to the Handler's AI Activity folder")
        result = _result_for(cfg, folder, allowlist, runner)
        return build_result(result, severity)
    except Exception as exc:                                 # a failing run is shown, never hidden, and never takes a scan down
        return CheckResult(CHECK_ID, "ERROR", severity, f"AI sanity check could not run: {type(exc).__name__}: {exc}")
