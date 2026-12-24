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
command text. "Check and accept" on the card accepts a command: the line goes to the Handler's allowlist, which both programs use. A finding that is
not one command (something was switched on or off, several lines together, rows that could not be read) is explained instead: Shield remembers this
event in history\\ai_sanity_known.json, and the next one is reported again.
What Shield can show to be harmless by itself, it does not ask (ai_proof.py): the details name each one with its proof. Never a finding with severity high.

A scan only reads. It opens the newest `max_files` day files and the allowlist and writes nothing. A run over an unchanged folder is not repeated:
the result is kept until a day file or the allowlist changes, or `max_cache_age_seconds` pass.
A PASS means "none of the signatures matched what the log says". The hash-chain check (ai_activity_chain) watches the log itself.

Settings (config.json -> checks -> ai_sanity): enabled, severity (default HIGH, used when nothing more specific applies),
activity_dir (default %USERPROFILE%\\EverydayAI-Handler\\ai-activity, the Handler's own default), allowlist_file (default
%USERPROFILE%\\EverydayAI-Handler\\ai-sanity\\allowlist.txt, the Handler's), max_files (default 3 days), max_cache_age_seconds (default 900,
0 = run every scan).
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

import ai_proof
import review
from engine import CheckResult

CHECK_ID = "ai_sanity"
KNOWN = Path(__file__).resolve().parent.parent / "history" / "ai_sanity_known.json"         # events that the owner explained (local, never committed)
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
HOW_TO_ACCEPT = ("Press Check and accept on this card: it shows each finding with its full text. If it is yours, type a reason and accept it; the "
                 "next scan leaves it out. If it is not yours, treat it as a real event. (EverydayAI-Handler can accept commands too and uses the same list.)")
HOW_TO_RESTORE = ("The rule files in ai_sanity\\signatures no longer match MANIFEST.sha256. Apps carry an unchanged copy of the package: restore "
                  "the folder from git or from the template, or if the change was a reviewed signature update, copy the whole updated package.")

_cache = {"key": None, "at": 0.0, "result": None, "prover": None, "proofs": {}, "open": False}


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
        out.append({"finding": oldest, "count": len(hits), "newest": max(times), "hits": hits})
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


def _skipped_key(result) -> str:
    """The stored rows that could not be read, as one event. Another number, or other rows, is another event."""
    return f"skipped|{result.quarantined}|{hashlib.sha256(json.dumps(result.quarantine_sample, sort_keys=True, default=str).encode()).hexdigest()[:24]}"


def _skipped_item(result) -> review.Item:
    where = "\n".join(f"{q.get('file', '?')} line {q.get('line', '?')}: {q.get('reason', '?')}" for q in result.quarantine_sample)
    return review.Item(_skipped_key(result), f"{result.quarantined} stored row(s) could not be checked", (("What", "these rows do not have the form that the log should have, so no rule looked at them"),),
                       where, "These rows are left out from now on. When other rows cannot be read, Shield reports it again.", events=(_skipped_key(result),))


def build_result(result, default_severity: str = "HIGH", known=(), known_problem: str = "", proofs=None) -> CheckResult:
    """Turn one engine RunResult into a CheckResult. Pure: no file is read. `known`: the events that the owner explained. `proofs`: {event: why it is harmless}."""
    from ai_sanity import runner
    proofs = proofs or {}
    findings = [f for f in result.findings if review.event_key(f) not in known and review.event_key(f) not in proofs]
    explained: dict = {}
    cleared: dict = {}
    for f in result.findings:
        if review.event_key(f) in proofs and review.event_key(f) not in known:
            line = f"{f.signature_id}: {proofs[review.event_key(f)]}"
            cleared[line] = cleared.get(line, 0) + 1
    for f in result.findings:
        if review.event_key(f) in known:
            explained[f.signature_id] = explained.get(f.signature_id, 0) + 1
    problems = runner.problems(result) + ([known_problem] if known_problem else [])
    if result.quarantined and _skipped_key(result) in known:
        problems = [p for p in problems if not p.startswith(f"{result.quarantined} stored row(s)")]
        explained["rows that could not be checked"] = result.quarantined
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
    if cleared:
        tail.append(f"cleared by Shield, because it has the proof ({sum(cleared.values())}):")
        tail += [f"      {line}" + (f" (x{n})" if n > 1 else "") for line, n in sorted(cleared.items())]
    if explained:
        tail.append("explained by you: " + ", ".join(f"{what} x{n}" for what, n in sorted(explained.items())))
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
    _cache.update(key=key, at=time.monotonic(), result=result, prover=None, proofs={})
    return result


def _proofs(config: dict, folder: Path, max_files: int, result) -> dict:
    """{event: why it is harmless} for what Shield can show by itself (ai_proof.py). Looked at again in every scan: a file can change later."""
    ask = [f for f in result.findings if f.signature_id in ai_proof.RULES]
    if not ask:
        return {}
    if _cache["prover"] is None:                                     # the stored rows stay the same as long as the result does
        names = [p.name for p in sorted(folder.glob("ai-activity-*.jsonl"))[-max(1, max_files):]]
        _cache["prover"] = ai_proof.Prover(folder, names, config, review.stored_rows(folder, [r for f in result.findings for r in f.refs]))
    found = {review.event_key(f): _cache["prover"](f) for f in ask}
    return {k: v for k, v in found.items() if v}


def review_label() -> str:
    """Nothing to decide when every finding is explained and only a source could not be read."""
    return "Check and accept..." if _cache["open"] else ""


def review_items(config: dict) -> list:
    """What the check and accept window shows: one item per command of the last scan."""
    from ai_sanity import runner
    from ai_sanity.loader import load_signatures
    if _cache["result"] is None:
        raise review.ReviewError("There is no scan result yet. Press Scan Now first.")
    result, known = _cache["result"], review.load_known(KNOWN)
    groups = _groups([f for f in result.findings if review.event_key(f) not in known and review.event_key(f) not in _cache["proofs"]], runner)
    items = review.as_events(review.command_items(groups, os.path.expandvars(_cfg(config)["activity_dir"]), load_signatures().signatures), groups)
    return items + ([_skipped_item(result)] if result.quarantined and _skipped_key(result) not in known else [])


def review_accept(config: dict, item, reason: str) -> bool:
    if item.events:
        return review.know(KNOWN, item, reason)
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
        try:
            known, trouble = review.load_known(KNOWN), ""
        except review.ReviewError as exc:
            known, trouble = {}, str(exc)
        _cache["proofs"] = _proofs(config, folder, int(cfg["max_files"]), result)
        _cache["open"] = any(review.event_key(f) not in known and review.event_key(f) not in _cache["proofs"] for f in result.findings) or bool(result.quarantined and _skipped_key(result) not in known)
        return build_result(result, severity, known, trouble, _cache["proofs"])
    except Exception as exc:                                 # a failing run is shown, never hidden, and never takes a scan down
        return CheckResult(CHECK_ID, "ERROR", severity, f"AI sanity check could not run: {type(exc).__name__}: {exc}")
