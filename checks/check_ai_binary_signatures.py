"""
Check: ai_binary_signatures
Are the programs an AI assistant runs on this PC the genuine, signed, unchanged ones? Looks at the programs themselves (not what they
do): the assistants' own executables and the interpreters and shells they use, plus any .exe path that an assistant's own commands
named in the AI Activity log. A trojanized node.exe or a replaced claude.exe is the supply-chain case this exists for.

Watched programs: the names in `watch` (default claude, node, python, git, pwsh, powershell, wsl, cmd, ollama), found on PATH and in
`extra_dirs`, every program in the approved baseline that still exists (so the PATH of the process that runs the scan does not matter),
plus up to `max_log_paths` existing .exe files that commands of an assistant (an actor other than "unknown") named in the
newest day files of the AI Activity log. A name that is not installed is simply not checked.

For each program, from Windows itself (Get-AuthenticodeSignature and Get-FileHash, one hidden PowerShell call for the files that changed):
  signature status, signer (the certificate's CN), SHA-256, file version, size.

FAIL - HashMismatch (the file was changed after it was signed), or, for the watched list: NotTrusted (the signature does not chain to a
       trusted root), or the file differs from the approved baseline in a way an update does not explain (the signer changed, or the
       content changed while the version stayed the same).
WARN - a watched program is not signed, could not be verified (UnknownError), the baseline has not been approved yet, a program in the
       baseline is gone or changed with a new version (re-approve after an intended update), or a program an assistant's command named
       is NotTrusted. Unsigned programs named only in the log (your own scripts and tools) are counted, not warned about.
       Files inside a Microsoft Store app folder (WindowsApps) are not signed one by one: an unsigned one is a note, a broken one still FAILs.
PASS - everything checked is validly signed and matches the baseline.
SKIP - not Windows.  ERROR - Windows could not be asked.

The baseline (`baseline\\binary_baseline.json`, git-ignored; `binary_baseline_path` in config.json overrides it) is written only by
`python approve_binary_baseline.py`, never by a scan: the same rule as the MCP baseline. It holds path, SHA-256, signer, version, size for
the WATCHED programs. First run: no baseline, so you get the signature results plus a WARN that the baseline is not approved.

What leaves the PC: nothing. File contents and hashes are not sent anywhere (no VirusTotal, no online lookup). Windows itself may
contact the certificate authority to check revocation when it verifies a signature, as it does for any signed program; that is the
operating system's own behaviour and not something this check adds or can switch off.

Read-only apart from that baseline. The answer is kept in memory per file until its size or modification time changes or
`max_cache_age_seconds` (default 21600) pass. Paths are passed to PowerShell through an environment variable (data, never command text).

Settings (config.json -> checks -> ai_binary_signatures): enabled, severity (HIGH), watch, extra_dirs, use_activity_log (true),
activity_dir, max_files (2), max_log_paths (15), max_programs (40), max_cache_age_seconds (21600), query_timeout_seconds (120).
"""

from __future__ import annotations

import json
import logging
import ntpath
import os
import re
import shutil
import time
from pathlib import Path

from engine import CheckResult
from process_utils import run_hidden

CHECK_ID = "ai_binary_signatures"
IS_WINDOWS = os.name == "nt"
BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULTS = {
    "watch": ["claude.exe", "node.exe", "python.exe", "git.exe", "pwsh.exe", "powershell.exe", "wsl.exe", "cmd.exe", "ollama.exe"],
    "extra_dirs": ["%USERPROFILE%\\.local\\bin", "%LOCALAPPDATA%\\AnthropicClaude"],
    "use_activity_log": True,
    "activity_dir": "%USERPROFILE%\\EverydayAI-Handler\\ai-activity",
    "max_files": 2,
    "max_log_paths": 15,
    "max_programs": 40,
    "max_cache_age_seconds": 21600,
    "query_timeout_seconds": 120,
}
SHOWN = 20
HOW_TO_APPROVE = ("If you installed or updated these programs yourself, run  python approve_binary_baseline.py  (it shows what it will record and asks). "
                  "If you did not, treat the program as replaced: do not run it, and reinstall it from its publisher.")
LOG = logging.getLogger("EverydayAI-Shield")
_cache: dict = {}                                            # normalised path -> ((size, mtime_ns), checked at, result); memory only
_EXE_IN_TEXT = re.compile(r"[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n;'`]+\\)*[^\\/:*?\"<>|\r\n;'`]+?\.exe\b", re.I)
_CN = re.compile(r"(?:^|,\s*)CN=(\"[^\"]+\"|[^,]+)")

# The script reads its paths from an environment variable, one per line (a Windows path cannot contain a line break): a path is data, it can never become code.
# (Not JSON: Windows PowerShell 5.1 hands ConvertFrom-Json arrays back wrapped, which turned every path into a dictionary on the first real run.)
SCRIPT = r"""
$ErrorActionPreference = 'Continue'
$paths = @($env:EVERYDAYAI_PATHS -split "`n" | Where-Object { $_ })
$res = foreach ($p in $paths) {
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $p
    $i = Get-Item -LiteralPath $p
    [ordered]@{ path = $p; status = [string]$s.Status
                signer = $(if ($s.SignerCertificate) { [string]$s.SignerCertificate.Subject } else { '' })
                sha256 = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
                version = [string]$i.VersionInfo.FileVersion; size = [int64]$i.Length }
  } catch { [ordered]@{ path = $p; status = 'Error'; error = $_.Exception.GetType().Name } }
}
ConvertTo-Json -InputObject @($res) -Depth 4 -Compress
"""


# ---- pure rules --------------------------------------------------------------------------------------------------------------

def signer_name(subject: str) -> str:
    """The certificate's common name (the publisher), or the whole subject when there is none."""
    m = _CN.search(subject or "")
    return (m.group(1).strip('"') if m else (subject or "")).strip()


def exe_paths_in(text: str) -> list:
    """Absolute .exe paths written in a command (data only; the caller keeps the ones that exist)."""
    return [m.group(0).strip() for m in _EXE_IN_TEXT.finditer(text or "")]


def candidates(watch_hits: list, log_hits: list, limit: int) -> list:
    """[(path, origin)] - watched programs first, then log paths, each path once (case-insensitive), at most `limit`."""
    seen, out = set(), []
    for origin, paths in (("watch", watch_hits), ("log", log_hits)):
        for p in paths:
            key = _key(p)
            if key not in seen:
                seen.add(key)
                out.append((p, origin))
    return out[:max(1, int(limit))]


def baseline_entry(r: dict) -> dict:
    return {"sha256": r.get("sha256", ""), "signer": signer_name(r.get("signer", "")), "version": r.get("version", ""), "size": r.get("size", 0),
            "status": r.get("status", "")}


def _key(path: str) -> str:
    return ntpath.normcase(ntpath.normpath(path))


def is_packaged(path: str) -> bool:
    """A file inside a Microsoft Store (MSIX) app folder. Those files are not Authenticode-signed one by one; the package carries the signature."""
    return "\\windowsapps\\" in ntpath.normcase(path)


def evaluate(results: list, baseline: dict | None) -> dict:
    """-> {'fails': [...], 'warns': [...], 'notes': [...], 'ok': n}. `results` = [{path, origin, status, signer, sha256, version, size}...];
    `baseline` = {normalised path: entry} for the watched programs, or None when none has been approved yet."""
    fails, warns, notes, ok, unsigned_log = [], [], [], 0, 0
    watched = [r for r in results if r.get("origin") == "watch"]
    for r in results:
        name, status, watch = ntpath.basename(r["path"]), r.get("status", ""), r.get("origin") == "watch"
        if status == "HashMismatch":
            fails.append(f"[!] {name}: the file was changed after it was signed (signature does not match) - {r['path']}")
        elif status == "NotTrusted":
            (fails if watch else warns).append(f"[{'!' if watch else '~'}] {name}: the signature does not chain to a trusted publisher - {r['path']}")
        elif status == "NotSigned" and is_packaged(r["path"]):
            notes.append(f"{name} is a file of a packaged (Microsoft Store) app: not signed one by one, Windows protects it through the package - {r['path']}")
        elif status == "NotSigned":
            if watch:
                warns.append(f"[~] {name}: not signed - {r['path']}")
            else:
                unsigned_log += 1
        elif status != "Valid":
            if watch:
                warns.append(f"[~] {name}: could not be verified ({r.get('error') or status or 'no result'}) - {r['path']}")
        else:
            ok += 1
    if unsigned_log:
        notes.append(f"{unsigned_log} program(s) named by an assistant's commands are not signed (your own tools?); not warned about")
    if baseline is None:
        if watched:
            warns.append("[~] No approved baseline yet: the signature results above are real, but a program that is replaced later cannot be noticed "
                         "until you run approve_binary_baseline.py")
        return {"fails": fails, "warns": warns, "notes": notes, "ok": ok}
    present = {_key(r["path"]) for r in results}
    for r in watched:
        if r.get("status") in ("Error", "") or (r.get("status") == "NotSigned" and is_packaged(r["path"])):
            continue                                              # could not be read this time (listed above), or a packaged app's file (noted above)
        name, was = ntpath.basename(r["path"]), baseline.get(_key(r["path"]))
        if was is None:
            warns.append(f"[~] {name}: not in the approved baseline (a new program) - {r['path']}")
            continue
        cur = baseline_entry(r)
        if cur["sha256"] == was.get("sha256"):
            continue
        if cur["signer"] != was.get("signer"):
            fails.append(f"[!] {name}: the signer changed from {was.get('signer') or '(unsigned)'} to {cur['signer'] or '(unsigned)'} - {r['path']}")
        elif cur["version"] == was.get("version"):
            fails.append(f"[!] {name}: the content changed but the version stayed {cur['version'] or '(none)'} - {r['path']}")
        else:
            warns.append(f"[~] {name}: updated {was.get('version') or '?'} -> {cur['version'] or '?'}; run approve_binary_baseline.py after you checked it was your update")
    for key in baseline:
        if key not in present:
            warns.append(f"[~] {ntpath.basename(key)}: in the baseline but no longer found on this PC (removed or moved)")
    return {"fails": fails, "warns": warns, "notes": notes, "ok": ok}


# ---- finding programs, collecting, baseline ---------------------------------------------------------------------------------------

def find_watched(cfg: dict, which=shutil.which, isfile=os.path.isfile, getsize=os.path.getsize) -> list:
    """Existing, non-empty programs for the watched names: PATH first, then extra_dirs. (A zero-byte file is an app-execution alias stub, not a program.)"""
    out = []
    dirs = [os.path.expandvars(d) for d in cfg["extra_dirs"]]
    for name in cfg["watch"]:
        found = [which(name)] + [os.path.join(d, name) for d in dirs]
        for p in found:
            if p and isfile(p) and getsize(p) > 0:
                out.append(os.path.normpath(p))
    return out


def find_in_log(cfg: dict, exists=os.path.isfile) -> list:
    """Existing .exe paths named by commands of an assistant (actor other than 'unknown') in the newest day files, newest first. [] when unavailable."""
    if not cfg["use_activity_log"]:
        return []
    folder = Path(os.path.expandvars(cfg["activity_dir"]))
    if not folder.is_dir():
        return []
    try:
        from ai_sanity.sources import DayFileSource
        records = DayFileSource(folder, max_files=int(cfg["max_files"])).records()
    except Exception:                                          # the log is a convenience source here; this check works without it
        return []
    paths, seen = [], set()
    for rec in sorted(records, key=lambda r: r.ts, reverse=True):
        if rec.actor in ("", "unknown") or rec.source not in ("proc", "ps5", "ps7"):
            continue
        for p in exe_paths_in(rec.command):
            key = _key(p)
            if key not in seen and exists(p):
                seen.add(key)
                paths.append(ntpath.normpath(p))
                if len(paths) >= int(cfg["max_log_paths"]):
                    return paths
    return paths


def parse(text: str):
    start = (text or "").find("[")
    if start < 0:
        return None
    try:
        data = json.loads(text[start:])
    except ValueError:
        return None
    return data if isinstance(data, list) else None


def collect(paths: list, timeout: float, run=run_hidden):
    """One hidden PowerShell call for `paths` -> {path: result} or None. The command text is fixed; the paths travel in the environment."""
    if not paths:
        return {}
    paths = [p for p in paths if "\n" not in p and "\r" not in p]
    if not paths:
        return {}
    # PSModulePath is dropped so Windows PowerShell 5.1 uses its own module folders: started from PowerShell 7 it inherits PowerShell 7's, and then
    # cannot load Microsoft.PowerShell.Security (seen on the first real run: "the module could not be loaded").
    env = {**{k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}, "EVERYDAYAI_PATHS": "\n".join(paths)}
    try:
        done = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", SCRIPT], capture_output=True, text=True, errors="replace",
                   timeout=timeout, env=env)
    except Exception:
        return None
    rows = parse(getattr(done, "stdout", "") or "")
    return None if rows is None else {r["path"]: r for r in rows if isinstance(r, dict) and isinstance(r.get("path"), str)}


def verify(cands: list, cfg: dict, collector=None, clock=time.monotonic, stat=os.stat, cache: dict | None = None):
    """Results for every candidate (reading only files whose size or modification time changed, or whose last read is old).
    None = Windows could not be asked."""
    cache = _cache if cache is None else cache
    collector = collector or collect
    now, age = clock(), float(cfg["max_cache_age_seconds"])
    sigs, todo = {}, []
    for path, _origin in cands:
        key = os.path.normcase(path)
        try:
            st = stat(path)
        except OSError:
            continue
        sigs[key] = (st.st_size, st.st_mtime_ns)
        hit = cache.get(key)
        if not (age > 0 and hit and hit[0] == sigs[key] and 0 <= now - hit[1] < age):
            todo.append(path)
    fresh = {}
    if todo:
        got = collector(todo, float(cfg["query_timeout_seconds"]))
        if got is None:
            return None
        for path in todo:
            key = os.path.normcase(path)
            fresh[key] = got.get(path) or {"path": path, "status": "Error", "error": "NoAnswer"}
            if fresh[key].get("status") == "Error":
                cache.pop(key, None)                              # a failed read is asked again next time, never remembered
            else:
                cache[key] = (sigs[key], now, fresh[key])
    out = []
    for path, origin in cands:
        key = os.path.normcase(path)
        r = fresh.get(key) or (cache.get(key) or (None, None, None))[2]
        if r is not None:
            out.append({**r, "origin": origin, "path": path})
    return out


def baseline_path(config: dict) -> Path:
    custom = config.get("binary_baseline_path")
    return Path(os.path.expandvars(custom)) if custom else BASE_DIR / "baseline" / "binary_baseline.json"


def read_baseline(config: dict):
    """-> (baseline {lower path: entry} or None when none was approved, problem text or '')."""
    path = baseline_path(config)
    if not path.is_file():
        return None, ""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        programs = data["programs"]
        if not isinstance(programs, dict):
            raise ValueError("programs")
        return {_key(k): v for k, v in programs.items()}, ""
    except (OSError, ValueError, KeyError, TypeError):
        return None, f"{path.name} could not be read; it was left as it is. Run approve_binary_baseline.py to write a new one (the damaged file is kept as .bad)."


def build_baseline(results: list) -> dict:
    return {"version": 1, "programs": {ntpath.normpath(r["path"]): baseline_entry(r) for r in results
                                       if r.get("origin") == "watch" and r.get("status") == "Valid"}}


def write_baseline(config: dict, baseline: dict) -> Path:
    path = baseline_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            os.replace(path, path.with_name(path.name + ".bad"))      # a damaged file is kept, never overwritten
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(baseline, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)
    LOG.info("ai_binary_signatures: baseline written (%d program(s))", len(baseline["programs"]))
    return path


def baseline_programs(baseline: dict | None, isfile=os.path.isfile) -> list:
    """Programs from the approved baseline that still exist. They are always verified, so which folders happen to be on the PATH of the
    process that runs the scan (the window, the service, a shell) cannot make an approved program look removed."""
    return [path for path in (baseline or {}) if isfile(path)]


def gather(config: dict, collector=None, isfile=os.path.isfile) -> tuple:
    """-> (cfg, results or None, candidates)."""
    cfg = {**DEFAULTS, **config.get("checks", {}).get(CHECK_ID, {})}
    baseline, _problem = read_baseline(config)
    cands = candidates(find_watched(cfg) + baseline_programs(baseline, isfile), find_in_log(cfg), cfg["max_programs"])
    return cfg, verify(cands, cfg, collector), cands


def run(config: dict) -> CheckResult:
    own = config.get("checks", {}).get(CHECK_ID, {})
    severity = own.get("severity", "HIGH")
    if not IS_WINDOWS:
        return CheckResult(CHECK_ID, "SKIP", severity, "Not Windows: Authenticode signatures do not apply")
    cfg, results, cands = gather(config)
    if results is None:
        return CheckResult(CHECK_ID, "ERROR", severity, "Windows could not be asked to verify the programs (PowerShell gave no usable answer)",
                           ["The query timed out, PowerShell is blocked, or it printed something that is not JSON"])
    if not cands:
        return CheckResult(CHECK_ID, "SKIP", severity, "None of the watched programs was found on this PC (see watch and extra_dirs in config.json)")
    baseline, problem = read_baseline(config)
    verdict = evaluate(results, baseline)
    if problem:
        verdict["warns"].append(f"[~] {problem}")
    watched = sum(1 for r in results if r["origin"] == "watch")
    summary = f"{len(results)} program(s) checked ({watched} watched, {len(results) - watched} named in assistant commands), {verdict['ok']} validly signed"
    lines = verdict["fails"] + verdict["warns"]
    shown = lines[:SHOWN] + ([f"... and {len(lines) - SHOWN} more"] if len(lines) > SHOWN else [])
    if verdict["fails"]:
        return CheckResult(CHECK_ID, "FAIL", severity, f"{len(verdict['fails'])} program(s) an AI tool relies on look replaced or tampered with",
                           shown + verdict["notes"] + [summary], remediation=HOW_TO_APPROVE)
    if verdict["warns"]:
        return CheckResult(CHECK_ID, "WARN", severity, f"{len(verdict['warns'])} item(s) to look at in the programs AI tools run",
                           shown + verdict["notes"] + [summary], remediation=HOW_TO_APPROVE)
    return CheckResult(CHECK_ID, "PASS", severity, f"Programs AI tools run are signed and unchanged: {summary}", verdict["notes"] + [summary])
