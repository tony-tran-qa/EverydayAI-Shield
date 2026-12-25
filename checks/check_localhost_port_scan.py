"""
Check: localhost_port_scan
Detects unexpected services on localhost that may have been
spawned by AI tool processes (MCP servers, Claude Code, etc.)

Compares active listeners against a known-safe baseline.
"""

import csv
import re

import origins
import port_owner
import publishers
from engine import CheckResult
from process_utils import could_not_look, run_hidden


# Ports that are expected and safe on a developer laptop
DEFAULT_SAFE_PORTS = {
    # Web / dev
    80, 443, 3000, 3001, 4000, 5000, 8000, 8080, 8443,
    # Node / debugger
    1080, 9229,
    # Common DBs
    5432, 3306, 5984, 27017,
    # Windows core system ports (always present, not suspicious)
    135,    # RPC Endpoint Mapper (svchost)
    139,    # NetBIOS Session (svchost)
    445,    # SMB (System)
    # Windows ephemeral/dynamic service ports (lsass, wininit, svchost, services.exe)
    # These are assigned dynamically by Windows RPC in the 49152-65535 range
    # We whitelist the entire ephemeral range for known Windows system processes
    # (filtered by process name below, not port number alone)
    5040,   # svchost (Windows Runtime Broker / CDPSvc)
    7680,   # svchost (Windows Update Delivery Optimization)
    # Ollama (checked in detail by its own dedicated check)
    11434,  60104,
    # Lenovo system software (SmartConnect, Nahimic audio)
    50715, 9080,
}

# Windows system processes that legitimately hold ephemeral ports
WINDOWS_SYSTEM_PROCS = {
    "svchost.exe", "lsass.exe", "wininit.exe", "services.exe",
    "System", "smss.exe", "csrss.exe", "winlogon.exe",
    "spoolsv.exe", "dashost.exe", "RuntimeBroker.exe",
    "SearchIndexer.exe", "MsMpEng.exe",
    # Lenovo
    "SmartConnect.exe", "NahimicService.exe", "LenovoVantageService.exe",
}
SYSTEM_NAMES = {n.lower() for n in WINDOWS_SYSTEM_PROCS}
AI_TOOL_PORTS = {
    11434: "Ollama",
    3000: "MCP/Dev server",
    8765: "Claude MCP default",
    5678: "n8n",
    7860: "Gradio (Hugging Face)",
    7861: "Gradio alt",
    8501: "Streamlit",
    11111: "Generic MCP bridge",
    50000: "Jupyter kernel",
    8888: "Jupyter Notebook",
    8889: "Jupyter alt",
    4040: "ngrok tunnel (!)",
    4041: "ngrok alt (!)",
}


def get_listening_ports() -> list[dict]:
    """Return list of {port, pid, process} for all LISTENING TCP ports on localhost."""
    listeners = []
    try:
        result = run_hidden(
            ["netstat", "-ano"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode != 0 or "TCP" not in result.stdout:           # a running PC always has some
            raise RuntimeError("netstat gave no list of connections")
        for line in result.stdout.splitlines():
            if "LISTENING" not in line:
                continue
            parts = line.split()
            if len(parts) < 4:
                continue
            local_addr = parts[1]
            pid = parts[-1]
            # Only localhost/all-interface bindings
            match = re.match(r'(?:127\.0\.0\.1|0\.0\.0\.0|\[::\]|\[::1\]):(\d+)', local_addr)
            if match:
                port = int(match.group(1))
                is_all_iface = "0.0.0.0" in local_addr or "[::]" in local_addr
                listeners.append({
                    "port": port,
                    "pid": pid,
                    "all_interfaces": is_all_iface,
                    "addr": local_addr
                })
    except Exception as e:
        listeners.append({"error": str(e)})
    return listeners


# Vendor-documented ports (preferred rule). A listener is accepted only when BOTH the
# port is in the vendor's documented range AND the owning process is that vendor's binary.
# Extend or override with config["vendor_port_rules"] (same shape).
DEFAULT_VENDOR_PORT_RULES = [
    {
        "vendor": "JetBrains IDE",
        "processes": ["pycharm64.exe", "idea64.exe", "webstorm64.exe", "phpstorm64.exe"],
        # 63342 = built-in web server default, next free port used when busy (range width assumed);
        # 6942-6991 = IDE inter-process communication (50 ports)
        "ports": [[63342, 63351], [6942, 6991]],
        "source": "JetBrains IntelliJ Support: 'Internal/Local ports 63342, 6942'",
    },
]


def get_process_path(pid: str):
    """Full path of the process binary, or None when it cannot be known. A service is asked for by its service entry, so no administrator rights are needed."""
    return port_owner.Owners().file(pid) or None


def get_signer(path: str):
    """(status, subject) of the signature as Windows checks it, or (None, None). Asked again only when the file changed."""
    return publishers.signatures([path]).get(path, (None, None))


def _in_ranges(port: int, ranges) -> bool:
    return any(lo <= port <= hi for lo, hi in ranges)


def classify_listener(port, proc, pid, vendor_rules, allowed_processes,
                      path_fn=None, signer_fn=None):
    """Decide whether a listener is accounted for.

    Returns (verdict, note): verdict is "documented" (vendor port + vendor process),
    "process-rule" (name + path + signature verified), "unverified" (name matches an
    allowed process but its path or signature could not be verified), or None.
    """
    path_fn = path_fn or get_process_path
    signer_fn = signer_fn or get_signer
    pname = (proc or "").lower()

    # 1. Preferred: vendor-documented port AND vendor process
    for rule in vendor_rules:
        if pname in [x.lower() for x in rule.get("processes", [])] and _in_ranges(port, rule.get("ports", [])):
            return "documented", f"{rule['vendor']} documented port {port} ({proc}); source: {rule.get('source', 'vendor docs')}"

    # 2. Fallback: identify the binary itself (for dynamic ports)
    for rule in allowed_processes:
        if pname != rule.get("name", "").lower():
            continue
        path = path_fn(pid)
        if not path:
            return "unverified", f"{proc} matches an allowed process but its file could not be found out"
        needle = rule.get("path_contains")
        if needle and needle.lower() not in path.lower():
            continue
        signer_needle = rule.get("signer_contains")
        if signer_needle:
            status, subject = signer_fn(path)
            if status != "Valid" or not subject or signer_needle.lower() not in subject.lower():
                continue
        return "process-rule", f"{proc} verified by process rule (path {path})"
    return None, ""


def process_names() -> dict:
    """{process number: program name} of everything that runs, with one call for all."""
    try:
        said = run_hidden(["tasklist", "/NH", "/FO", "CSV"], capture_output=True, text=True, errors="replace", timeout=15).stdout
        found = {row[1]: row[0] for row in csv.reader(said.splitlines()) if len(row) > 4}
    except Exception:
        found = {}
    if not found:                                                              # a running PC always has some
        could_not_look("the names of the running programs (Windows gave no list)")
    return found


def run(config: dict) -> CheckResult:
    check_id = "localhost_port_scan"
    severity = config.get("checks", {}).get(check_id, {}).get("severity", "HIGH")
    safe_ports = set(config.get("known_safe_ports", [])) | DEFAULT_SAFE_PORTS
    vendor_rules = DEFAULT_VENDOR_PORT_RULES + list(config.get("vendor_port_rules", []))
    allowed_processes = list(config.get("allowed_processes", []))
    details = []
    issues = []
    warnings = []

    owners, judged = port_owner.Owners(), set()

    listeners = get_listening_ports()

    if any("error" in l for l in listeners):
        return CheckResult(
            check_id=check_id, status="ERROR", severity=severity,
            message="Could not enumerate localhost ports",
            details=[l.get("error", "") for l in listeners if "error" in l]
        )

    # The same service often listens on both 0.0.0.0 and [::]; evaluate each (port, pid) once
    seen = set()
    unique = []
    for listener in listeners:
        key = (listener.get("port"), listener.get("pid"))
        if "port" in listener and key in seen:
            # keep the all-interfaces flag if either binding was exposed
            for kept in unique:
                if (kept.get("port"), kept.get("pid")) == key and listener.get("all_interfaces"):
                    kept["all_interfaces"] = True
            continue
        seen.add(key)
        unique.append(listener)
    listeners = unique

    names, unexplained = process_names(), []
    for listener in listeners:
        if "port" not in listener:
            continue
        port = listener["port"]
        pid = listener.get("pid", "?")
        proc = names.get(pid, "unknown")
        listener["process"] = proc

        label = AI_TOOL_PORTS.get(port, "")
        flag = f"Port {port} ({proc}, PID {pid}){' [' + label + ']' if label else ''}"
        details.append(flag)

        # ngrok / tunnel detection — always an issue
        if port in (4040, 4041) or "ngrok" in proc.lower():
            issues.append(f"ngrok tunnel detected on port {port} — external tunnel active!")

        # Bound to all interfaces on unexpected port — skip system processes
        is_system_proc = proc.lower() in SYSTEM_NAMES
        if is_system_proc and proc.lower() != "system" and pid not in judged:          # a name alone proves nothing
            judged.add(pid)
            answer, path = owners.judge(proc, pid)
            if answer == "wrong":
                issues.append(f"{proc} (PID {pid}, port {port}) has the name of a trusted program but runs from {path}")
            elif answer == "no service":
                issues.append(f"{proc} (PID {pid}, port {port}) has the name of a Windows service but is not one")

        # Vendor-documented port first, then process identity (only evaluated when it matters)
        verdict = None
        needs_review = (
            port not in safe_ports and not is_system_proc
            and ((listener.get("all_interfaces") and port > 1024) or port > 49152)
        )
        if needs_review:
            verdict, note = classify_listener(port, proc, pid, vendor_rules, allowed_processes)
            if verdict in ("documented", "process-rule"):
                details.append(f"[ok] {note}")
            elif verdict == "unverified":
                warnings.append(note)
            else:
                unexplained.append(owners.file(pid))
        accounted_for = verdict in ("documented", "process-rule", "unverified")

        if (listener.get("all_interfaces") and port not in safe_ports and port > 1024
                and not is_system_proc and not accounted_for):
            issues.append(
                f"Service on port {port} ({proc}) bound to 0.0.0.0 — network-accessible"
            )

        # AI-tool ports that are unexpected
        if port in AI_TOOL_PORTS and port not in safe_ports:
            warnings.append(
                f"AI-tool-associated port {port} active ({AI_TOOL_PORTS[port]}, proc: {proc})"
            )

        # Completely unknown high port — only flag if NOT a Windows system process
        if port > 49152 and port not in safe_ports:
            if not is_system_proc and not accounted_for:
                warnings.append(f"Ephemeral-range listener on {port} ({proc}) — review if unexpected")

    for path, about in origins.under(unexplained).items():
        details += [f"About {path}:", *about]
    details.insert(0, f"Total localhost listeners: {len(listeners)}")

    if issues:
        return CheckResult(
            check_id=check_id, status="FAIL", severity=severity,
            message=f"{len(issues)} suspicious local service(s) detected",
            details=details + [f"[!] {i}" for i in issues] + [f"[~] {w}" for w in warnings],
            remediation=(
                "1. Kill unexpected processes: taskkill /PID <pid> /F\n"
                "2. If ngrok: remove it and block port 4040 in Windows Firewall\n"
                "3. Services bound to 0.0.0.0 should be restricted to 127.0.0.1"
            )
        )

    if warnings:
        return CheckResult(
            check_id=check_id, status="WARN", severity=severity,
            message=f"{len(warnings)} port(s) worth reviewing",
            details=details + [f"[~] {w}" for w in warnings],
            remediation="Review flagged ports and confirm they are intentionally running"
        )

    return CheckResult(
        check_id=check_id, status="PASS", severity=severity,
        message=f"Localhost services look normal ({len(listeners)} listeners)",
        details=details
    )
