"""
Check: suspicious_processes
Detects processes that show behavioral patterns consistent with
AI-tool-spawned malware (post-exploitation, persistence mechanisms).

Looks for:
- Scheduled tasks created by AI tool processes
- Registry Run keys added recently
- Processes with unusual parent-child relationships
- PowerShell with encoded commands (common obfuscation); the payload is decoded and judged. A command from a tool you accepted
  (trusted_encoded_parents) whose only red flag is a web address is a WARN-RISK with the full decoded text, not a FAIL
- curl/wget running outside expected dirs

An allowed task in the settings is known by its name and folder. A program that starts with Windows and has a valid signature of its
publisher is counted, and named with its publisher; one that only runs something else (a script host) stays in the list.
Under one without such a signature stands where it comes from (origins.py): who it says made it, what put it here and when, and whether you ever opened it.
"""

from process_utils import could_not_look, run_hidden
import hashlib
import ntpath
import os
import csv
import io
import re
from collections import Counter

import origins
import publishers
from engine import CheckResult

CHECK_ID = "suspicious_processes"


def is_allowed_task(task_name: str, task_cmd: str, allowed: list) -> bool:
    """A task is allowed only when BOTH its name prefix and its command path match an entry
    in config checks.suspicious_processes.allowed_tasks, e.g.
    {"name_prefix": "\\\\MyBackup", "command_contains": "C:\\\\Scripts\\\\"}.
    Requiring the command path stops a lookalike task name from hiding a malicious command."""
    return any(_entry_matches(e, task_name, task_cmd) for e in allowed or [])


def _entry_matches(entry, task_name: str, task_cmd: str) -> bool:
    """True when one allowlist entry matches a task by BOTH name prefix and command text."""
    if not isinstance(entry, dict):
        return False
    prefix = (entry.get("name_prefix") or "").lower()
    needle = (entry.get("command_contains") or "").lower()
    return bool(prefix and needle and task_name.lower().startswith(prefix) and needle in task_cmd.lower())


# Marks a detail line about an allowlist entry that no longer matches any task. run() turns it into a WARN.
STALE_PREFIX = "Stale allowlist entry"


RISKY_TASKS = [re.compile(p, re.IGNORECASE) for p in (
    r"powershell.*-enc",       # encoded PS command
    r"powershell.*-w.*hidden", # hidden window
    r"cmd.*\/c.*curl",
    r"node.*http",
    r"python.*socket",
    r"wscript",
    r"mshta",
)]


def _tasks() -> list:
    """[(name, command)] of every scheduled task, each pair once."""
    result = run_hidden(
        ["schtasks", "/query", "/fo", "LIST", "/v"],
        capture_output=True, text=True, timeout=15
    )
    name, seen = "", []
    for line in result.stdout.splitlines():
        if line.startswith("TaskName:"):
            name = line.split(":", 1)[-1].strip()
        elif "Task To Run:" in line:
            command = line.split(":", 1)[-1].strip()
            if command and name:
                seen.append((name, command))
    return list(dict.fromkeys(seen or _tasks_by_column()))


def _tasks_by_column() -> list:
    """On a Windows in another language the names of the lines are translated. In the table form the order of the columns is the same everywhere: the second is the name, the ninth what it runs."""
    result = run_hidden(["schtasks", "/query", "/fo", "CSV", "/v", "/nh"], capture_output=True, text=True, timeout=30)
    return [(row[1].strip(), row[8].strip()) for row in csv.reader(io.StringIO(result.stdout or "")) if len(row) > 8 and row[1].startswith("\\") and row[8].strip()]


def _is_risky(command: str) -> bool:
    return any(p.search(command) for p in RISKY_TASKS)


def check_scheduled_tasks(allowed_tasks=()) -> tuple[list[str], list[str]]:
    issues, details = [], []
    try:
        seen_tasks = _tasks()
        if not seen_tasks:
            could_not_look("the scheduled tasks (Windows gave no list that could be read)")
        for name, command in seen_tasks:
            if not _is_risky(command):
                continue
            if is_allowed_task(name, command, allowed_tasks):
                details.append(f"Allowed scheduled task (config): {name}")
            else:                                                     # also with a well-known company in its name: everybody can give a task any name
                issues.append(f"Suspicious scheduled task: '{name}' runs: {command[:80]}")
        # An allowlist entry that matches no existing task is left over (task deleted or renamed):
        # report it so it gets removed. Skipped when the query returned nothing at all.
        if seen_tasks:
            for entry in allowed_tasks or []:
                if isinstance(entry, dict) and not any(_entry_matches(entry, n, c) for n, c in seen_tasks):
                    details.append(
                        f"{STALE_PREFIX}: no scheduled task matches name '{entry.get('name_prefix')}' "
                        f"with command containing '{entry.get('command_contains')}'. "
                        f"Remove it from config.json (checks.suspicious_processes.allowed_tasks) if the task was deleted.")
    except Exception as e:
        details.append(f"Scheduled task check error: {e}")
        could_not_look("the scheduled tasks")
    return issues, details


# ---- programs that start with Windows

# Signed by Microsoft or another publisher, but what counts is what they are told to run.
HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe", "conhost.exe", "wsl.exe", "bash.exe",
         "python.exe", "pythonw.exe", "py.exe", "pyw.exe", "node.exe", "java.exe", "javaw.exe", "explorer.exe", "forfiles.exe", "schtasks.exe", "wmic.exe", "installutil.exe", "msbuild.exe"}
_VALUE = re.compile(r"^\s*(.+?)\s{2,}REG_\w+\s+(\S.*)$")


def program_of(line: str) -> str:
    """The program file in a line of `reg query`, or '' when it cannot be told or only runs something else."""
    m = _VALUE.match(line)
    value = os.path.expandvars(m[2]).strip() if m else ""
    found = re.match(r'"([^"]+)"|(.+?\.exe)(?=\s|$)', value, re.IGNORECASE)
    path = (found[1] or found[2]) if found else ""
    return path if path.lower().endswith(".exe") and re.split(r"[\\/]", path.lower())[-1] not in HOSTS else ""


def _by_publisher(lines: list) -> list[str]:
    """The entries whose program has a valid signature as one line, the others one by one."""
    programs = {line: program_of(line) for line in lines}
    known = publishers.signed_by([p for p in programs.values() if p])
    count = Counter(known[p] for p in programs.values() if p in known)
    from_where = origins.under([p for p in programs.values() if p and p not in known])
    out = [text for line, p in programs.items() if p not in known for text in (f"Run key entry: {line.strip()[:80]}", *from_where.get(p, []))]
    if count:
        out.append(f"{sum(count.values())} program(s) that start with Windows have a valid signature of their publisher: " + ", ".join(f"{who} ({n})" for who, n in count.most_common()))
    return out


def check_registry_run_keys() -> tuple[list[str], list[str]]:
    issues, details = [], []
    run_keys = [
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ]
    ai_patterns = [
        r"node\b", r"python\b", r"ollama", r"claude",
        r"npx", r"uvx", r"powershell.*-enc"
    ]
    plain = []
    for key in run_keys:
        try:
            result = run_hidden(
                ["reg", "query", key],
                capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.splitlines():
                if "REG_" not in line:
                    continue
                for pat in ai_patterns:
                    if re.search(pat, line, re.IGNORECASE):
                        # Ollama itself is expected when it was installed; its name somewhere else in the line proves nothing
                        if ntpath.basename(program_of(line)).lower() in ("ollama.exe", "ollama app.exe"):
                            details.append(f"Ollama in startup (expected): {line.strip()[:80]}")
                        else:
                            issues.append(f"AI-related startup entry in {key}: {line.strip()[:80]}")
                            if about := origins.under([program_of(line)]).get(program_of(line)):
                                details += [f"About {program_of(line)}:", *about]
                        break
                else:
                    plain.append(line)
        except Exception as e:
            details.append(f"Registry check error ({key}): {e}")
            could_not_look("the programs that start with Windows (registry)")
    return issues, details + _by_publisher(plain)


# -EncodedCommand with any PowerShell abbreviation (-e, -ec, -enc ...) followed by a long
# base64 blob. Requiring the blob avoids matching harmless flags such as "-Encoding UTF8".
ENCODED_PS_PATTERN = re.compile(r"\s-(?:e|ec|en[a-z]*)\s+['\"]?[A-Za-z0-9+/=]{20,}", re.IGNORECASE)


def find_encoded_commands(command_lines) -> list[str]:
    """Return the command lines that carry an encoded PowerShell payload. Pure function."""
    return [ln for ln in command_lines if ENCODED_PS_PATTERN.search(" " + ln)]


# Content that makes a decoded payload suspicious: download cradles, in-memory execution,
# hidden windows, policy/AMSI bypass. Many legitimate tools (MCP shell wrappers, installers)
# also use -EncodedCommand, so the payload is decoded and judged instead of flagged blindly.
HARD_PAYLOAD = re.compile(
    r"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|\bcurl\b|"
    r"invoke-expression|\biex\b|frombase64string|start-bitstransfer|-w(?:indowstyle)?\s+hidden|"
    r"amsi|bypass|reflection\.assembly|virtualalloc",
    re.IGNORECASE,
)
URL_PAYLOAD = re.compile(r"https?://", re.IGNORECASE)         # a web address alone: suspicious, but not a download cradle by itself
SUSPICIOUS_PAYLOAD = re.compile(HARD_PAYLOAD.pattern + "|" + URL_PAYLOAD.pattern, re.IGNORECASE)


def decode_encoded_command(line: str) -> str | None:
    """Decode the base64 (UTF-16LE) payload of an -EncodedCommand line, or None if undecodable."""
    import base64
    m = re.search(r"\s-(?:e|ec|en[a-z]*)\s+['\"]?([A-Za-z0-9+/=]{20,})", " " + line, re.IGNORECASE)
    if not m:
        return None
    try:
        return base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-16-le")
    except Exception:
        return None


def _payload_id(line: str) -> str:
    """Short fingerprint, so different commands with the same opening text stay separate findings."""
    return hashlib.sha1((decode_encoded_command(line) or line).encode("utf-8", "replace")).hexdigest()[:8]


def classify_encoded_command(line: str) -> tuple[bool, str]:
    """Return (suspicious, decoded_preview). Undecodable payloads count as suspicious."""
    decoded = decode_encoded_command(line)
    if decoded is None:
        return True, "(could not decode)"
    preview = " ".join(decoded.split())[:90]
    hit = SUSPICIOUS_PAYLOAD.search(decoded)
    if hit:      # the preview is only the start of the command; say what made it suspicious, even when that is further in
        preview += " [matched: " + " ".join(decoded[hit.start():hit.start() + 70].split()) + "]"
    return bool(hit), preview


# A detail line starting with this text is an encoded command from a tool you accepted, run() turns it into a WARN-RISK.
RISK_PREFIX = "Accepted tool encoded command"


def trusted_entry_for(source: str, decoded: str | None, trusted) -> dict | None:
    """The config entry that accepts this command, or None. An entry is {"parent": "python.exe -m windows_mcp", "starts_with": "<start of the
    decoded command>"}: BOTH must match (the parent text exactly, ignoring case, and the decoded command must begin with starts_with), so a
    lookalike process or a command that does not start the way the tool's commands do is not accepted."""
    if not decoded:
        return None
    for entry in trusted or []:
        if not isinstance(entry, dict):
            continue
        parent, start = (entry.get("parent") or "").strip().lower(), entry.get("starts_with") or ""
        if parent and start and source.strip().lower() == parent and decoded.lstrip().startswith(start):
            return entry
    return None


def get_powershell_command_lines() -> list[str]:
    """Command lines of running powershell/pwsh processes.

    Uses CIM through PowerShell: wmic.exe was removed from current Windows 11 builds,
    so the old wmic call silently never worked there.
    """
    result = run_hidden(
        ["powershell", "-NoProfile", "-Command",
         "$all=@{}; Get-CimInstance Win32_Process | ForEach-Object { $all[[int]$_.ProcessId]=$_ }; "
         "$all.Values | Where-Object { $_.Name -in 'powershell.exe','pwsh.exe' } | ForEach-Object { "
         "$p=$all[[int]$_.ParentProcessId]; $n=if($p){$p.Name}else{'exited process'}; "
         "if($p.CommandLine -match '\\s-m\\s+([\\w.]+)'){$n+=' -m '+$matches[1]}; "
         "'parent='+$n+[char]9+$_.CommandLine }"],
        capture_output=True, text=True, timeout=20
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip()[:120] or f"exit code {result.returncode}")
    return [ln for ln in result.stdout.splitlines() if ln.strip()]


def check_encoded_powershell(trusted=()) -> tuple[list[str], list[str]]:
    issues, details, quiet = [], [], Counter()
    try:
        for line in find_encoded_commands(get_powershell_command_lines()):
            source = ""
            if line.startswith("parent="):
                source, _, line = line.partition("\t")
            suspicious, preview = classify_encoded_command(line)
            started = f" (started by {source[7:]})" if source else ""
            decoded = decode_encoded_command(line)
            if suspicious and source and trusted_entry_for(source[7:], decoded, trusted) and not HARD_PAYLOAD.search(decoded):
                # An accepted tool, and the only thing that made it suspicious is a web address: show it in full, as an accepted risk.
                details.append(f"{RISK_PREFIX} ({source[7:]}) contains a web address, id {_payload_id(line)}, decoded: {' '.join(decoded.split())[:2000]}")
            elif suspicious:
                issues.append(f"Suspicious encoded PowerShell command running{started}, id {_payload_id(line)}, decoded: {preview}")
            else:
                quiet[f"Encoded PowerShell with benign-looking payload (tool wrapper?): {preview}"] += 1
    except Exception as e:
        details.append(f"PowerShell check error: {e}")
        could_not_look("the running PowerShell commands")
    return issues, details + [text + (f" ({n} times)" if n > 1 else "") for text, n in quiet.items()]


def run(config: dict) -> CheckResult:
    check_id = CHECK_ID
    severity = config.get("checks", {}).get(check_id, {}).get("severity", "HIGH")
    all_issues = []
    all_details = []

    allowed_tasks = config.get("checks", {}).get(check_id, {}).get("allowed_tasks", [])

    # Run sub-checks
    trusted = config.get("checks", {}).get(check_id, {}).get("trusted_encoded_parents", [])
    for fn in [lambda: check_scheduled_tasks(allowed_tasks), check_registry_run_keys, lambda: check_encoded_powershell(trusted)]:
        issues, details = fn()
        all_issues.extend(issues)
        all_details.extend(details)

    if all_issues:
        return CheckResult(
            check_id=check_id, status="FAIL", severity=severity,
            message=f"{len(all_issues)} suspicious process/persistence indicator(s)",
            details=all_details + [f"⚠ {i}" for i in all_issues],
            remediation=(
                "1. Review scheduled tasks: schtasks /query /fo LIST /v\n"
                "2. Clean registry Run keys: regedit → HKCU/HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\n"
                "3. Kill suspicious PowerShell: taskkill /IM powershell.exe /F (with caution)\n"
                "4. Run a full scan with your antivirus (Windows Security > Virus & threat protection) immediately if persistence is detected"
            )
        )

    risks = [d for d in all_details if d.startswith(RISK_PREFIX)]
    if risks:
        return CheckResult(
            check_id=check_id, status="WARN-RISK", severity=severity,
            message=f"{len(risks)} encoded PowerShell command(s) from an accepted tool contain a web address",
            details=all_details,
            remediation=(
                "The tool is one you accepted (config: checks.suspicious_processes.trusted_encoded_parents), and nothing in the command is a download "
                "cradle or an in-memory execution. Read the decoded text above; it is shown in full. If you did not ask for it, treat it as FAIL."
            )
        )

    stale = [d for d in all_details if d.startswith(STALE_PREFIX)]
    if stale:
        return CheckResult(
            check_id=check_id, status="WARN", severity=severity,
            message=f"{len(stale)} allowed scheduled-task entr{'y' if len(stale) == 1 else 'ies'} no longer match any task",
            details=all_details,
            remediation=(
                "The task was probably deleted or renamed. Remove the matching entry from "
                "config.json > checks > suspicious_processes > allowed_tasks, then restart the Shield."
            )
        )

    return CheckResult(
        check_id=check_id, status="PASS", severity=severity,
        message="No suspicious AI-related process persistence detected",
        details=all_details or ["Scheduled tasks, registry Run keys, and PS processes look clean"]
    )
