"""
Check: network_beaconing
Detects suspicious outbound network connections from AI tool processes.

Red flags:
- AI process connecting to paste/tunnel sites
- Node/Python processes beaconing to unexpected IPs
- Connections from ollama/claude to non-Anthropic/OpenAI endpoints

An address often has no useful name of its own, so the check also looks at the names this PC asked for (Windows' own DNS memory, read-only, nothing is
sent). A listed site found only that way is a WARN: one address can serve many sites. Settings (checks -> network_beaconing): use_dns_cache (true).

A product of yours can sign a note for each connection (Sign-And-Recognize, products/). When you allowed that product with your own signature, and Windows
confirms that the connection belongs to it, the connection is known and the card names the product. A site on the suspicious list is reported all the same.
"""

import json
import subprocess
from collections import Counter
import process_facts
from process_utils import own_processes, run_hidden
import re
import ipaddress
import socket
from engine import CheckResult
from own_signature.book import BookError
from products import permits


KNOWN_SAFE_DOMAINS = [
    "anthropic.com", "claude.ai", "openai.com", "chatgpt.com",
    "ollama.ai", "huggingface.co", "github.com", "npmjs.com",
    "registry.npmjs.org", "pypi.org", "raw.githubusercontent.com",
    "api.anthropic.com", "api.openai.com", "sentry.io",
    "microsoft.com", "windows.com", "windowsupdate.com",
    "amazonaws.com", "compute-1.amazonaws.com",
    "googleusercontent.com", "ollama.com",
    "localhost", "127.0.0.1", "::1",
]

SUSPICIOUS_DOMAINS = [
    "pastebin.com", "paste.ee", "hastebin.com",
    "ngrok.io", "ngrok-free.app", "serveo.net", "localhost.run",
    "webhook.site", "requestbin.com", "pipedream.net",
    "transfer.sh", "file.io", "0x0.st",
    "discord.com/api/webhooks",  # common exfil target
]


# Hosts whose live DNS answers identify the AI vendors' own IPs. A raw IP with no reverse
# DNS is accepted only if it is one of these addresses (forward-confirmed, not guessed).
SENTINEL_HOSTS = ["api.anthropic.com", "claude.ai", "api.openai.com", "chatgpt.com"]


def is_known_safe(hostname: str, extra_domains=()) -> bool:
    """True if hostname is a known-safe domain or a subdomain of one.

    Matching on a suffix boundary (not a substring) stops lookalikes such as
    'anthropic.com.evil.net' or 'notgithub.com' from being treated as safe.
    extra_domains lets config.json add trusted domains (same boundary matching).
    """
    host = (hostname or "").lower().rstrip(".")
    safe_list = list(KNOWN_SAFE_DOMAINS) + [d.lower().rstrip(".") for d in extra_domains]
    return any(host == safe or host.endswith("." + safe) for safe in safe_list)


def _normalize_ip(value: str):
    try:
        return str(ipaddress.ip_address(value.split("%")[0]))
    except ValueError:
        return None


def resolve_safe_ips() -> set:
    """Current IP addresses (v4 and v6, normalized) of the sentinel vendor hosts."""
    return {ip for host in SENTINEL_HOSTS for ip in addresses_of(host)}


def addresses_of(host: str) -> set:
    try:
        return {ip for info in socket.getaddrinfo(host, 443) if (ip := _normalize_ip(info[4][0]))}
    except (OSError, UnicodeError):
        return set()


def product_notes() -> list:
    """What your own products signed in the last hour. [] when that cannot be told: then nothing is explained by it."""
    try:
        return permits.Permits().notes()[0]
    except (OSError, BookError):
        return []


def reverse_lookup(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ip


ASK_CACHE = ("Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Type -in 1, 5, 28 -and $_.Data } | "
             "ForEach-Object { [pscustomobject]@{ n = $_.Name; t = [int]$_.Type; d = [string]$_.Data; e = $_.Entry } } | ConvertTo-Json -Compress")
ALIAS = 5                    # a CNAME: one name stands for another


def asked_names() -> dict:
    """{address: {names}} from Windows' DNS memory. Aliases are followed, so the name that was asked for is found too. {} when Windows does not say."""
    try:
        out = run_hidden(["powershell", "-NoProfile", "-NonInteractive", "-Command", ASK_CACHE], capture_output=True, text=True, timeout=20)
        rows = json.loads(out.stdout or "[]")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {}
    names, stands_for = {}, {}
    for row in rows if isinstance(rows, list) else [rows]:
        if not isinstance(row, dict):
            continue
        name, data = str(row.get("n") or "").lower().rstrip("."), str(row.get("d") or "").lower().rstrip(".")
        if row.get("t") == ALIAS:
            stands_for.setdefault(data, set()).add(name)
        elif _normalize_ip(data):
            names.setdefault(_normalize_ip(data), set()).update(n for n in (name, str(row.get("e") or "").lower().rstrip(".")) if n)
    for found in names.values():
        todo = list(found)
        while todo:
            more = stands_for.get(todo.pop(), set()) - found
            found |= more
            todo += more
    return names


def is_listed(name: str, listed) -> str:
    """The listed site this name is, or belongs to; '' when there is none. Compared at a dot, so notngrok.io is not ngrok.io."""
    name = (name or "").lower().rstrip(".")
    for site in listed:
        host = site.lower().split("/")[0]
        if host and (name == host or name.endswith("." + host)) and "/" not in site:
            return site
    return ""


def get_ai_connections(ai_processes: list[str]) -> list[dict]:
    """Get established outbound connections from AI-related processes."""
    connections = []
    try:
        # Get all established connections with PIDs
        result = run_hidden(
            ["netstat", "-ano"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode != 0 or "TCP" not in result.stdout:           # a running PC always has some
            raise RuntimeError("netstat gave no list of connections")
        # Get process list
        proc_result = run_hidden(
            ["tasklist", "/NH", "/FO", "CSV"],
            capture_output=True, text=True, timeout=10
        )
        # Build PID -> process name map
        pid_map = {}
        for line in proc_result.stdout.splitlines():
            parts = [p.strip('"') for p in line.split('","')]
            if len(parts) >= 2:
                pid_map[parts[1]] = parts[0]
        if not pid_map:                                                    # without it no connection can be tied to a program
            raise RuntimeError("tasklist gave no list of programs")

        for line in result.stdout.splitlines():
            if "ESTABLISHED" not in line and "CLOSE_WAIT" not in line:
                continue
            parts = line.split()
            if len(parts) < 5:
                continue
            local = parts[1]
            remote = parts[2]
            pid = parts[-1]
            proc_name = pid_map.get(pid, "unknown")

            # Only care about AI-adjacent processes
            if not any(ai in proc_name.lower() for ai in ai_processes):
                continue

            # Skip localhost connections
            if remote.startswith("127.") or remote.startswith("[::1]"):
                continue

            remote_ip = remote.rsplit(":", 1)[0].strip("[]")
            remote_port = remote.rsplit(":", 1)[-1]

            connections.append({
                "process": proc_name,
                "pid": pid,
                "local": local,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "remote_host": ""  # resolved later
            })

    except Exception as e:
        connections.append({"error": str(e)})

    return connections


def run(config: dict) -> CheckResult:
    check_id = "network_beaconing"
    severity = config.get("checks", {}).get(check_id, {}).get("severity", "HIGH")
    ai_processes = config.get("known_ai_processes", ["ollama", "claude", "node", "python"])
    suspicious_domains = config.get("suspicious_domains", []) + SUSPICIOUS_DOMAINS
    details = []
    issues = []
    warnings = []

    extra_safe = config.get("known_safe_domains", [])
    safe_ips = None  # resolved lazily, only if a raw-IP connection shows up

    connections = get_ai_connections(ai_processes)

    if any("error" in c for c in connections):
        return CheckResult(
            check_id=check_id, status="ERROR", severity=severity,
            message="Could not enumerate network connections",
            details=[c.get("error", "") for c in connections if "error" in c]
        )

    ai_conns = [c for c in connections if "error" not in c]

    if not ai_conns:
        return CheckResult(
            check_id=check_id, status="PASS", severity=severity,
            message="No AI tool processes with active external connections",
            details=["No established connections from AI processes detected"]
        )

    details.append(f"Active AI process connections: {len(ai_conns)}")
    own, notes = own_processes(), product_notes()
    signed_by = {str(n.pid) for n in notes}
    facts = {c["pid"]: process_facts.facts(c["pid"]) for c in ai_conns if c["pid"] in signed_by}          # at once: a short run may be over soon
    asked = asked_names() if config.get("checks", {}).get(check_id, {}).get("use_dns_cache", True) else {}

    lines = Counter((c["process"], c["pid"], c["remote_ip"], c["remote_port"]) for c in ai_conns)
    for conn in {(c["process"], c["pid"], c["remote_ip"], c["remote_port"]): c for c in ai_conns}.values():        # several to one place are one line
        remote, same = conn["remote_ip"], lines[conn["process"], conn["pid"], conn["remote_ip"], conn["remote_port"]]
        proc = conn["process"]
        port = conn["remote_port"]

        # Try reverse lookup (non-blocking, timeout handled)
        hostname = reverse_lookup(remote)
        conn["remote_host"] = hostname

        conn_str = f"{proc} (PID {conn['pid']}) -> {hostname} [{remote}]:{port}"
        details.append(f"  {conn_str}" + (f" ({same} connections)" if same > 1 else ""))

        # Check against suspicious domain list
        for sus_domain in suspicious_domains:
            if sus_domain.lower() in hostname.lower():
                issues.append(f"Connection to suspicious domain: {sus_domain} from {proc}")
                break
        else:
            by_name = {site for site in (is_listed(n, suspicious_domains) for n in asked.get(_normalize_ip(remote), ())) if site}
            for site in sorted(by_name):
                warnings.append(f"AI process {proc} (PID {conn['pid']}) talks to an address this PC looked up as {site}")
            if by_name:
                continue

        # Check if it's a known-safe domain
        is_safe = is_known_safe(hostname, extra_safe)
        if not is_safe and conn["pid"] in own:
            details.append("    [ok] Shield itself, for a look you started")
            is_safe = True
        if not is_safe and hostname == remote:
            if safe_ips is None:
                safe_ips = resolve_safe_ips()
            if _normalize_ip(remote) in safe_ips:
                details.append(f"    [ok] {remote} is a current address of a known AI vendor host")
                is_safe = True
        if not is_safe and (note := permits.explains(notes, conn["pid"], {hostname, *asked.get(_normalize_ip(remote), ())}, _normalize_ip(remote), addresses_of)):
            if not permits.confirmed(note, facts.get(conn["pid"])):
                warnings.append(f"{proc} (PID {conn['pid']}) -> {hostname}: there is a note of {note.product}, but "
                                + ("Windows says that this is another program" if facts.get(conn["pid"]) else "Windows could not confirm the program: it is over, or cannot be looked at"))
                continue
            details.append(f"    [ok] {note.product} signed for it, and Windows confirms the program: {note.host}" + (f" ({' '.join(note.why.split())})" if note.why.strip() else ""))
            is_safe = True
        if not is_safe and hostname != remote:
            # Unknown domain -- warn
            warnings.append(f"AI process {proc} connecting to unrecognized host: {hostname}")
        elif not is_safe and hostname == remote:
            # Raw IP -- worth noting
            names = sorted(asked.get(_normalize_ip(remote), ()))[:3]
            warnings.append(f"AI process {proc} connecting to raw IP {remote}:{port} "
                            + (f"(this PC looked it up as {', '.join(names)})" if names else "(no domain)"))

    if issues:
        return CheckResult(
            check_id=check_id, status="FAIL", severity=severity,
            message=f"Suspicious outbound connection(s) from AI processes: {len(issues)} detected",
            details=details + [f"[!] {i}" for i in issues],
            remediation=(
                "1. Identify the process: tasklist /FI \"PID eq <pid>\"\n"
                "2. Kill if unauthorized: taskkill /PID <pid> /F\n"
                "3. Block domain in Windows Firewall or hosts file\n"
                "4. If from an MCP server, remove it immediately and audit source code"
            )
        )

    if warnings:
        return CheckResult(
            check_id=check_id, status="WARN", severity=severity,
            message=f"AI processes have {len(warnings)} connection(s) to look at",
            details=details + [f"[~] {w}" for w in warnings],
            remediation="Review unrecognized connections -- they may be legitimate CDNs or telemetry endpoints"
        )

    return CheckResult(
        check_id=check_id, status="PASS", severity=severity,
        message=f"AI process network connections look normal ({len(ai_conns)} conn(s))",
        details=details
    )

