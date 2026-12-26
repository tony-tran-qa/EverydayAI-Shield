#!/usr/bin/env python3
"""nmap_health - local Nmap health check with a verdict, baseline diff and CSV logs.

One script shared by the Claude skill `nmap-health-scan` and the EverydayAI-Shield
check `check_nmap_health`, so both use the same scans and the same verdict rules.

Scans THIS PC only (127.0.0.1, plus this PC's own LAN address to see which ports other
devices could reach). Uses TCP connect scans (-sT), so no admin rights are needed.
Standard library only; Nmap must be installed.

Verdicts: PASS, WARN, FAIL, INCONCLUSIVE (a required check did not run).
  FAIL          a script reported VULNERABLE, SSLv2/v3 is on, or a CVE with CVSS >= 7.0 matched
  WARN          policy problems (TLS 1.0/1.1, 3DES, cert expiring), LIKELY VULNERABLE,
                lower-CVSS CVE matches, a port that is new compared with the approved baseline,
                or no approved baseline yet
  INCONCLUSIVE  a required check errored or produced no result, so it cannot be called a pass
Exit codes: 0 PASS, 1 WARN, 2 FAIL, 3 INCONCLUSIVE, 4 scan already running, 5 other error.

Logs (in --log-dir): runs_YYYY.csv, findings_YYYY.csv (one pair per year, rolled to _partN
when a file passes 5 MB), latest.json, baseline.json, raw/run_<id>.zip (newest 10 only).
The folder is kept at 40 files or fewer by deleting the oldest raw zips.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import socket
import subprocess
from process_utils import run_hidden, popen_hidden
import sys
import tempfile
import time
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, asdict
from datetime import datetime, date
from pathlib import Path

import state_file

NMAP_CANDIDATES = [r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"]
DEFAULT_VULSCAN = r"C:\Program Files (x86)\Nmap-scripts\vulscan\vulscan.nse"
DEFAULT_LOG_DIR = os.path.join(os.path.expanduser("~"), "nmap-health-scan")
MAX_FILES = 40
KEEP_RAW = 10
MAX_CSV_BYTES = 5 * 1024 * 1024
MAX_EXPECTED_OPEN_PORTS = 40   # a normal laptop has roughly 10-30 open ports; more is flagged as abnormal
MAX_PORTS_ANALYZED = 100      # hard cap on ports sent to the slower service/script phases
MAX_LOCAL_IPS = 4            # this PC's own IPv4 addresses that will be scanned; more is flagged
CERT_WARN_DAYS = 30
DYNAMIC_PORT_START = 10000  # ports at or above this are compared by owning process: IDEs and Windows services pick new ports each run
SSL_SCRIPTS = "ssl-heartbleed,ssl-cert,ssl-enum-ciphers,ssl-dh-params,ssl-poodle,ssl-ccs-injection"
REQUIRED_SCRIPTS = set(SSL_SCRIPTS.split(","))
EXIT_CODES = {"PASS": 0, "WARN": 1, "FAIL": 2, "INCONCLUSIVE": 3}
RUN_FIELDS = ["run_id", "started", "mode", "verdict", "fail", "warn", "inconclusive",
              "loopback_ports", "lan_ports", "new_ports", "closed_ports", "duration_s",
              "nmap_version"]
FINDING_FIELDS = ["run_id", "severity", "port", "check", "message", "evidence"]


@dataclass
class Finding:
    severity: str      # FAIL, WARN, INCONCLUSIVE, INFO
    port: str
    check: str
    message: str
    evidence: str = ""


class ScanBusy(Exception):
    pass


# ---------------------------------------------------------------- parsing

def is_script_error(out: str) -> bool:
    s = (out or "").strip()
    return s.startswith("ERROR") or "Script execution failed" in s or s.startswith("TIMEOUT")


def parse_xml(path):
    """Nmap XML -> {'version', 'hosts': [{'addr', 'ports': {n: {...}}, 'hostscripts': {}}]} or None."""
    try:
        root = ET.parse(path).getroot()
    except Exception:
        return None
    hosts = []
    for h in root.findall("host"):
        addr = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") == "ipv4"), "")
        ports = {}
        for p in h.findall("ports/port"):
            st = p.find("state")
            sv = p.find("service")
            ports[int(p.get("portid"))] = {
                "proto": p.get("protocol"),
                "state": st.get("state") if st is not None else "",
                "service": dict(sv.attrib) if sv is not None else {},
                "scripts": {s.get("id"): s.get("output", "") for s in p.findall("script")},
            }
        hs = {s.get("id"): s.get("output", "") for s in h.findall("hostscript/script")}
        hosts.append({"addr": addr, "ports": ports, "hostscripts": hs})
    return {"version": root.get("version", ""), "hosts": hosts}


STATE_RE = re.compile(r"State:\s*(LIKELY VULNERABLE|VULNERABLE)", re.I)


def parse_state(port, sid, out):
    """The weaknesses in an NSE answer ("State: VULNERABLE" or "LIKELY VULNERABLE"), one finding for each: an answer can name several, and also some that this PC does not have.
    The title is the line above the state, the numbers are in the lines below it."""
    lines = [text for text in (line.strip(" \t|_") for line in (out or "").splitlines()) if text]
    states = [i for i, line in enumerate(lines) if re.match(r"State:", line, re.I)]
    found = []
    for i, end in zip(states, states[1:] + [len(lines)]):
        state = STATE_RE.match(lines[i])
        if not state:
            continue
        above = lines[i - 1] if i else ""
        title = above if above and not re.fullmatch(r"(?:NOT |LIKELY )?VULNERABLE:?", above, re.I) else sid
        ids = next((m.group(1).strip() for line in lines[i + 1:end] if (m := re.match(r"IDs?:\s*(.+)", line))), "")
        text = f"{title} ({ids})" if ids else title
        if state.group(1).upper() == "VULNERABLE":
            found.append(Finding("FAIL", str(port), sid, text, "State: VULNERABLE"))
        else:
            found.append(Finding("WARN", str(port), sid, f"{text} - LIKELY VULNERABLE (heuristic check, not confirmed)", "State: LIKELY VULNERABLE"))
    return found


def parse_ciphers(port, out):
    f = []
    protos = re.findall(r"(?m)^[\s|_]*(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1):", out or "")
    old = [p for p in protos if p in ("SSLv2", "SSLv3")]
    legacy = [p for p in protos if p in ("TLSv1.0", "TLSv1.1")]
    if old:
        f.append(Finding("FAIL", str(port), "ssl-enum-ciphers", f"{', '.join(old)} enabled", ", ".join(protos)))
    if legacy:
        f.append(Finding("WARN", str(port), "ssl-enum-ciphers", f"{' and '.join(legacy)} enabled (deprecated by RFC 8996)",
                         ", ".join(protos)))
    if re.search(r"SWEET32|3DES", out or ""):
        f.append(Finding("WARN", str(port), "ssl-enum-ciphers", "3DES cipher suites enabled (SWEET32)", "3DES"))
    if re.search(r"WITH_(RC4|NULL|DES_CBC|DES40)|_EXPORT_", out or ""):
        f.append(Finding("WARN", str(port), "ssl-enum-ciphers", "weak cipher suite enabled (RC4/NULL/EXPORT/DES)", ""))
    g = re.search(r"least strength:\s*([A-F])", out or "")
    if g and g.group(1) in "DEF":
        f.append(Finding("WARN", str(port), "ssl-enum-ciphers", f"weakest cipher grade {g.group(1)}", g.group(0)))
    return f


def parse_cert(port, out, today):
    f = []
    m = re.search(r"Not valid after:\s*(\d{4})-(\d{2})-(\d{2})", out or "")
    if m:
        days = (date(int(m.group(1)), int(m.group(2)), int(m.group(3))) - today).days
        when = f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
        if days < 0:
            f.append(Finding("WARN", str(port), "ssl-cert", f"certificate expired on {when}", when))
        elif days <= CERT_WARN_DAYS:
            f.append(Finding("WARN", str(port), "ssl-cert", f"certificate expires in {days} days ({when})", when))
    k = re.search(r"Public Key type:\s*rsa", out or "", re.I)
    b = re.search(r"Public Key bits:\s*(\d+)", out or "")
    if k and b and int(b.group(1)) < 2048:
        f.append(Finding("WARN", str(port), "ssl-cert", f"RSA key only {b.group(1)} bits", b.group(0)))
    return f


def parse_vulners(port, out):
    best = {}
    for cid, score in re.findall(r"(CVE-\d{4}-\d{4,7})\s+(\d+(?:\.\d+)?)", out or ""):
        best[cid] = max(float(score), best.get(cid, 0.0))
    if not best:
        return []
    top_id = max(best, key=best.get)
    top = best[top_id]
    sev = "FAIL" if top >= 7.0 else "WARN"
    return [Finding(sev, str(port), "vulners",
                    f"{len(best)} CVE match(es) by service version; highest {top_id} CVSS {top} (version match only - verify)",
                    ", ".join(sorted(best)[:10]))]


def parse_vulscan(port, out):
    ids = set(re.findall(r"\[(CVE-\d{4}-\d{4,7})\]", out or ""))
    if not ids:
        return []
    return [Finding("WARN", str(port), "vulscan",
                    f"{len(ids)} possible CVE match(es) by version string (fuzzy, local DB - verify)",
                    ", ".join(sorted(ids)[:10]))]


def analyze_port(port, info, today, expect_tls=False):
    """Findings for one open port from its service info and script outputs."""
    f = []
    scripts = info.get("scripts", {})
    for sid, out in scripts.items():
        if is_script_error(out):
            sev = "INCONCLUSIVE" if sid in REQUIRED_SCRIPTS else "INFO"
            f.append(Finding(sev, str(port), sid, "script error: " + (out or "").strip().splitlines()[0][:120]))
            continue
        f.extend(parse_state(port, sid, out))
        if sid == "ssl-enum-ciphers":
            f.extend(parse_ciphers(port, out))
        elif sid == "ssl-cert":
            f.extend(parse_cert(port, out, today))
        elif sid == "vulners":
            f.extend(parse_vulners(port, out))
        elif sid == "vulscan":
            f.extend(parse_vulscan(port, out))
    if expect_tls and info.get("service", {}).get("tunnel") == "ssl" and "ssl-enum-ciphers" not in scripts:
        f.append(Finding("INCONCLUSIVE", str(port), "ssl-enum-ciphers", "TLS port but the cipher check returned nothing"))
    return f


def merge_info_errors(findings):
    """Collapse repeated advisory 'script error' INFO lines into one line per script."""
    keep, grouped = [], {}
    for x in findings:
        if x.severity == "INFO" and x.message.startswith("script error"):
            grouped.setdefault(x.check, []).append(x.port)
        else:
            keep.append(x)
    for sid, ports in grouped.items():
        keep.append(Finding("INFO", ",".join(ports), sid,
                            f"advisory script errored on {len(ports)} port(s); its result is not counted"))
    return keep

# ---------------------------------------------------------------- verdict and baseline

def compute_verdict(findings):
    sev = {x.severity for x in findings}
    if "FAIL" in sev:
        return "FAIL"
    if "INCONCLUSIVE" in sev:
        return "INCONCLUSIVE"
    if "WARN" in sev:
        return "WARN"
    return "PASS"


def port_key(port, proc):
    """High ports (IDEs, Windows RPC) change between runs and boots, so they are compared by owning process, not number."""
    if port >= DYNAMIC_PORT_START:
        return f"{(proc or '?').lower()}@dyn"
    return str(port)


def diff_baseline(base, loopback_keys, lan_keys):
    if base is None:
        return [Finding("WARN", "", "baseline",
                        "No approved baseline yet - review the open ports, then run: nmap_health.py --approve-baseline")]
    out = []
    new_lo = sorted(set(loopback_keys) - set(base.get("loopback", [])))
    new_lan = sorted((set(lan_keys) - set(base.get("lan", []))) - set(new_lo))
    gone = sorted(set(base.get("loopback", [])) - set(loopback_keys))
    for k in new_lo:
        out.append(Finding("WARN", k, "baseline", f"CHANGED: new listening port/service {k} not in the approved baseline"))
    for k in new_lan:
        out.append(Finding("WARN", k, "baseline", f"CHANGED: {k} is now reachable from the LAN (it was not before)"))
    for k in gone:
        out.append(Finding("INFO", k, "baseline", f"{k} was in the baseline but is no longer listening"))
    return out


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return None


def save_json(path, data):
    state_file.write(path, data, indent=2, default=str)


# ---------------------------------------------------------------- logging

def _cell(x):
    s = str(x).replace("\r", " ").replace("\n", " | ")
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s


def append_csv(path, fields, rows, max_bytes=MAX_CSV_BYTES):
    path = Path(path)
    if path.exists() and path.stat().st_size > max_bytes:
        n = 1
        while path.with_name(f"{path.stem}_part{n}{path.suffix}").exists():
            n += 1
        path.rename(path.with_name(f"{path.stem}_part{n}{path.suffix}"))
    new = not path.exists()
    with open(path, "a", newline="", encoding="utf-8-sig" if new else "utf-8") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(fields)
        for r in rows:
            w.writerow([_cell(r.get(k, "")) for k in fields])


def count_files(log_dir):
    return sum(1 for p in Path(log_dir).rglob("*") if p.is_file())


def prune(log_dir, max_files=MAX_FILES, keep_raw=KEEP_RAW):
    notes = []
    raw = Path(log_dir) / "raw"
    zips = sorted(raw.glob("run_*.zip")) if raw.exists() else []
    while len(zips) > keep_raw:
        zips.pop(0).unlink()
    while count_files(log_dir) > max_files and len(zips) > 1:
        zips.pop(0).unlink()
    if count_files(log_dir) > max_files:
        notes.append(f"log folder holds {count_files(log_dir)} files (limit {max_files}); only CSV/JSON files remain - review manually")
    return notes


def write_logs(log_dir, result, raw_files, max_bytes=MAX_CSV_BYTES):
    log_dir = Path(log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    year = result["started"][:4]
    c = result["counts"]
    append_csv(log_dir / f"runs_{year}.csv", RUN_FIELDS, [{
        "run_id": result["run_id"], "started": result["started"], "mode": result["mode"],
        "verdict": result["verdict"], "fail": c["FAIL"], "warn": c["WARN"], "inconclusive": c["INCONCLUSIVE"],
        "loopback_ports": ";".join(result["loopback_keys"]), "lan_ports": ";".join(result["lan_keys"]),
        "new_ports": ";".join(result["new_ports"]), "closed_ports": ";".join(result["closed_ports"]),
        "duration_s": result["duration_s"], "nmap_version": result["nmap_version"]}], max_bytes)
    append_csv(log_dir / f"findings_{year}.csv", FINDING_FIELDS,
               [{**{"run_id": result["run_id"]}, **x} for x in result["findings"]], max_bytes)
    save_json(log_dir / "latest.json", result)
    if raw_files:
        (log_dir / "raw").mkdir(exist_ok=True)
        with zipfile.ZipFile(log_dir / "raw" / f"run_{result['run_id']}.zip", "w", zipfile.ZIP_DEFLATED) as z:
            for p in raw_files:
                if Path(p).exists():
                    z.write(p, Path(p).name)
    return prune(log_dir)


def verdict_line(r):
    c = r["counts"]
    return (f"NMAP HEALTH VERDICT: {r['verdict']} | {c['FAIL']} fail, {c['WARN']} warn, "
            f"{c['INCONCLUSIVE']} inconclusive | mode {r['mode']} | {r['finished']} | log {r['log_dir']}")


def report(r):
    lines = [verdict_line(r)]
    for x in r["findings"]:
        if x["severity"] != "INFO":
            lines.append(f"  [{x['severity']}] port {x['port'] or '-'} {x['check']}: {x['message']}")
    for x in r["findings"]:
        if x["severity"] == "INFO":
            lines.append(f"  [info] {x['check']}: {x['message']}")
    for n in r.get("notes", []):
        lines.append(f"  [note] {n}")
    return "\n".join(lines)

# ---------------------------------------------------------------- running Nmap

def find_nmap(explicit=None):
    for c in ([explicit] if explicit else []) + NMAP_CANDIDATES:
        if c and Path(c).is_file():
            return str(c)
    return shutil.which("nmap")


def run_nmap(nmap, args, xml_path, timeout):
    flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    try:
        run_hidden([nmap, *args, "-oX", str(xml_path)], capture_output=True, text=True,
                       timeout=timeout, creationflags=flags)
        return parse_xml(xml_path), ""
    except subprocess.TimeoutExpired:
        return None, f"timed out after {timeout}s"
    except Exception as e:  # noqa: BLE001
        return None, str(e)


def nmap_version(nmap):
    try:
        out = run_hidden([nmap, "--version"], capture_output=True, text=True, timeout=20).stdout
        m = re.search(r"Nmap version (\S+)", out)
        return m.group(1) if m else ""
    except Exception:
        return ""


def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # UDP connect sends nothing; it only picks the outbound interface
        ip = s.getsockname()[0]
        return None if ip.startswith("127.") else ip
    except Exception:
        return None
    finally:
        s.close()


def local_ips():
    """This PC's own IPv4 addresses (never loopback or link-local), outbound-route address first."""
    found = []
    ip = lan_ip()
    if ip:
        found.append(ip)
    try:
        found.extend(i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET))
    except OSError:
        pass
    out = []
    for x in found:
        if not x.startswith(("127.", "169.254.")) and x not in out:
            out.append(x)
    return out

def listener_names():
    """{port: process name} from Get-NetTCPConnection; empty on failure (names are optional)."""
    cmd = ("Get-NetTCPConnection -State Listen | ForEach-Object { $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; "
           "[pscustomobject]@{port=[int]$_.LocalPort;name=$p.ProcessName} } | ConvertTo-Json -Compress")
    try:
        out = run_hidden(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True,
                             timeout=30, creationflags=0x08000000 if os.name == "nt" else 0).stdout.strip()
        data = json.loads(out) if out else []
        if isinstance(data, dict):
            data = [data]
        return {int(d["port"]): (d.get("name") or "") for d in data}
    except Exception:
        return {}


def vulscan_db_year(vulscan_path):
    csvp = Path(vulscan_path).parent / "cve.csv"
    try:
        years = [int(y) for y in re.findall(r"CVE-(\d{4})-", csvp.read_text(encoding="utf-8", errors="ignore"))]
        return max(years) if years else None
    except Exception:
        return None


def acquire_lock(log_dir, stale_minutes=45):
    lock = Path(log_dir) / "scan.lock"
    if lock.exists() and time.time() - lock.stat().st_mtime < stale_minutes * 60:
        return None
    lock.write_text(str(os.getpid()), encoding="utf-8")
    return lock


def _open_ports(data, name, findings):
    """Open ports from a one-host discovery result; flag an unexpected host count."""
    if not data:
        return []
    if len(data["hosts"]) != 1:
        findings.append(Finding("WARN", "", name, f"unexpected host count {len(data['hosts'])} (expected 1)"))
    return sorted({p for h in data["hosts"] for p, i in h["ports"].items() if i["state"] == "open"})


def run_scan(mode="quick", log_dir=None, nmap_path=None, vulscan_path=DEFAULT_VULSCAN, quiet=True):
    started = datetime.now()
    log_dir = Path(log_dir or os.environ.get("NMAP_HEALTH_LOG_DIR") or DEFAULT_LOG_DIR)
    log_dir.mkdir(parents=True, exist_ok=True)
    lock = acquire_lock(log_dir)
    if lock is None:
        raise ScanBusy("a scan is already running")
    tmp = Path(tempfile.mkdtemp(prefix="nmaphealth_"))
    findings, phases, raw_files = [], [], []
    loopback_ports, lan_by_ip, ips, procs = [], {}, [], {}
    today = started.date()
    try:
        nmap = find_nmap(nmap_path)
        if not nmap:
            findings.append(Finding("INCONCLUSIVE", "", "setup", "Nmap not found; nothing was scanned"))
        else:
            def phase(name, args, timeout):
                if not quiet:
                    print(f"[phase] {name} ...", flush=True)
                xml = tmp / f"{name}.xml"
                t0 = time.time()
                data, err = run_nmap(nmap, args, xml, timeout)
                raw_files.append(xml)
                phases.append({"name": name, "seconds": round(time.time() - t0, 1), "ok": data is not None, "error": err})
                if data is None:
                    findings.append(Finding("INCONCLUSIVE", "", name, f"phase '{name}' did not complete ({err or 'no usable output'})"))
                return data

            def deep(target, ports, label):
                """Service detection + SSL/Heartbleed (and, in full mode, vulners/vulscan/vuln-and-safe) on one target."""
                out, plist = [], ",".join(map(str, ports))
                s = phase(f"service_tls_{label}", ["-sT", "-Pn", "-sV", "--version-intensity", "5", "-p", plist,
                                                   "--script", SSL_SCRIPTS, target], 900)
                for h in (s or {"hosts": []})["hosts"]:
                    for p, i in h["ports"].items():
                        if i["state"] == "open":
                            out.extend(analyze_port(p, i, today, expect_tls=True))
                if mode == "full":
                    scripts = f"{vulscan_path},vulners,vuln and safe" if Path(vulscan_path).is_file() else "vulners,vuln and safe"
                    v = phase(f"vuln_{label}", ["-sT", "-Pn", "-sV", "--version-intensity", "5", "-p", plist,
                                                "--script", scripts, target], 1500)
                    for h in (v or {"hosts": []})["hosts"]:
                        for p, i in h["ports"].items():
                            if i["state"] == "open":
                                out.extend(analyze_port(p, i, today))
                        for sid, o in h["hostscripts"].items():
                            out.extend(parse_state("host", sid, o))
                return out

            procs = listener_names()
            d = phase("discovery", ["-sT", "-Pn", "-p-", "-T4", "--open", "127.0.0.1"], 600)
            loopback_ports = _open_ports(d, "discovery", findings)
            if d is not None:
                ips = local_ips()
                if len(ips) > MAX_LOCAL_IPS:
                    findings.append(Finding("WARN", "", "local_ips",
                                            f"{len(ips)} local IPv4 addresses (expected at most {MAX_LOCAL_IPS}): {', '.join(ips)}; "
                                            f"only the first {MAX_LOCAL_IPS} were scanned (VPN, Hyper-V, WSL or Docker adapters?)"))
                    ips = ips[:MAX_LOCAL_IPS]
                if not ips:
                    findings.append(Finding("INFO", "", "lan_discovery", "no LAN address found; LAN exposure not checked"))
                for ip in ips:
                    e = phase(f"lan_discovery_{ip}", ["-sT", "-Pn", "-p-", "-T4", "--open", ip], 600)
                    if e is not None:
                        lan_by_ip[ip] = _open_ports(e, f"lan_discovery_{ip}", findings)

                lan_ports = sorted({p for v in lan_by_ip.values() for p in v})
                all_ports = sorted(set(loopback_ports) | set(lan_ports))
                if len(all_ports) > MAX_EXPECTED_OPEN_PORTS:
                    findings.append(Finding("WARN", "", "port_count",
                                            f"unusually many open ports: {len(all_ports)} (expected at most {MAX_EXPECTED_OPEN_PORTS}) - "
                                            "review for scanners, tunnels or service sprawl"))
                if not all_ports:
                    findings.append(Finding("INFO", "", "discovery", "no open TCP ports found on this PC"))

                targets = []
                if loopback_ports:
                    targets.append(("127.0.0.1", loopback_ports, "loopback"))
                for ip, ports in lan_by_ip.items():
                    only = [p for p in ports if p not in loopback_ports]   # ports not already covered via loopback
                    if only:
                        targets.append((ip, only, ip))
                budget = MAX_PORTS_ANALYZED
                for target, ports, label in targets:
                    take = ports[:max(budget, 0)]
                    budget -= len(take)
                    if len(take) < len(ports):
                        findings.append(Finding("INCONCLUSIVE", "", "port_cap",
                                                f"{len(ports) - len(take)} port(s) on {target} not analyzed (cap {MAX_PORTS_ANALYZED} ports per run)"))
                    if take:
                        findings.extend(deep(target, take, label))
                if mode == "full":
                    yr = vulscan_db_year(vulscan_path)
                    if yr and yr < today.year - 1:
                        findings.append(Finding("INFO", "", "vulscan", f"vulscan database is stale (newest CVE is CVE-{yr}); do not rely on it for recent CVEs"))

        lan_ports = sorted({p for v in lan_by_ip.values() for p in v})
        findings = merge_info_errors(findings)
        lo_keys = sorted({port_key(p, procs.get(p, "")) for p in loopback_ports})
        lan_keys = sorted({port_key(p, procs.get(p, "")) for p in lan_ports})
        base = load_json(log_dir / "baseline.json")
        discovery_ok = any(p["name"] == "discovery" and p["ok"] for p in phases)
        base_findings = diff_baseline(base, lo_keys, lan_keys) if discovery_ok else []
        findings.extend(base_findings)
        verdict = compute_verdict(findings)
        counts = {k: sum(1 for x in findings if x.severity == k) for k in ("FAIL", "WARN", "INCONCLUSIVE")}
        finished = datetime.now()
        result = {
            "run_id": started.strftime("%Y%m%d-%H%M%S"), "started": started.isoformat(timespec="seconds"),
            "finished": finished.strftime("%Y-%m-%d %H:%M"), "mode": mode, "verdict": verdict, "counts": counts,
            "loopback_ports": loopback_ports, "lan_ports": lan_ports, "local_ips": ips,
            "open_port_count": len(set(loopback_ports) | set(lan_ports)),
            "loopback_keys": lo_keys, "lan_keys": lan_keys,
            "new_ports": [x.port for x in base_findings if x.severity == "WARN" and x.port],
            "closed_ports": [x.port for x in base_findings if x.severity == "INFO"],
            "baseline_approved": (base or {}).get("approved"), "phases": phases, "notes": [],
            "duration_s": round((finished - started).total_seconds(), 1),
            "nmap_version": nmap_version(nmap) if nmap else "", "log_dir": str(log_dir),
            "findings": [asdict(x) for x in findings],
        }
        result["notes"].extend(write_logs(log_dir, result, raw_files))
        return result
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        try:
            lock.unlink()
        except OSError:
            pass

# ---------------------------------------------------------------- helpers for callers (Shield)

def scan_running(log_dir, stale_minutes=45):
    lock = Path(log_dir) / "scan.lock"
    return lock.exists() and time.time() - lock.stat().st_mtime < stale_minutes * 60


def read_latest(log_dir):
    return load_json(Path(log_dir) / "latest.json")


def latest_age_hours(latest):
    try:
        return (datetime.now() - datetime.fromisoformat(latest["started"])).total_seconds() / 3600
    except Exception:
        return None


def _python_exe():
    exe = Path(sys.executable)
    if exe.name.lower() in ("python.exe", "pythonw.exe", "python", "python3"):
        return str(exe)
    cand = Path(sys.base_prefix) / "python.exe"
    return str(cand) if cand.is_file() else (shutil.which("python") or str(exe))


def start_background(mode, log_dir):
    """Start a detached scan and return at once (used by the Shield check so its loop never blocks)."""
    flags = (0x00000008 | 0x08000000) if os.name == "nt" else 0  # DETACHED_PROCESS | CREATE_NO_WINDOW
    popen_hidden([_python_exe(), str(Path(__file__).resolve()), "--mode", mode, "--log-dir", str(log_dir), "--quiet"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                     creationflags=flags, close_fds=True)


def approve_baseline(log_dir):
    latest = read_latest(log_dir)
    if not latest or "loopback_keys" not in latest:
        return None
    base = {"approved": datetime.now().isoformat(timespec="seconds"), "from_run": latest["run_id"],
            "loopback": latest["loopback_keys"], "lan": latest["lan_keys"]}
    save_json(Path(log_dir) / "baseline.json", base)
    return base


def still_new(finding, base):
    """Is this baseline finding of the latest run still open, now that the owner may have accepted the port after the run?"""
    if finding.get("check") != "baseline" or not finding.get("port") or base is None:
        return True
    key, lan = finding["port"], "from the LAN" in str(finding.get("message"))
    return key not in base.get("lan" if lan else "loopback", [])


def accept_port(log_dir, key, reason):
    """Add one port of the latest run to the approved baseline, with the owner's reason. False when it is in there already, or there is nothing to add to."""
    latest, path = read_latest(log_dir), Path(log_dir) / "baseline.json"
    base = load_json(path)
    if not latest or base is None:
        return False
    added = False
    for name in ("loopback", "lan"):
        if key in latest.get(f"{name}_keys", []) and key not in base.get(name, []):
            base[name] = sorted([*base.get(name, []), key])
            added = True
    if added:
        base.setdefault("accepted", []).append({"port": key, "reason": reason, "date": datetime.now().isoformat(timespec="seconds")})
        save_json(path, base)
    return added


def main(argv=None):
    ap = argparse.ArgumentParser(description="Local Nmap health check with verdict, baseline diff and CSV logs")
    ap.add_argument("--mode", choices=["quick", "full"], default="quick",
                    help="quick: ports + service + Heartbleed/SSL (about 2 min); full adds vulners, vulscan, 'vuln and safe' (10+ min)")
    ap.add_argument("--log-dir", default=None, help="log folder (default: env NMAP_HEALTH_LOG_DIR or ~/nmap-health-scan)")
    ap.add_argument("--nmap", default=None)
    ap.add_argument("--vulscan", default=DEFAULT_VULSCAN)
    ap.add_argument("--approve-baseline", action="store_true", help="save the latest run's ports as the approved baseline")
    ap.add_argument("--show-latest", action="store_true", help="print the latest verdict without scanning")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    log_dir = Path(a.log_dir or os.environ.get("NMAP_HEALTH_LOG_DIR") or DEFAULT_LOG_DIR)
    if a.approve_baseline:
        b = approve_baseline(log_dir)
        if not b:
            print("No latest run to approve; run a scan first.")
            return 5
        print(f"Baseline approved from run {b['from_run']}: loopback {b['loopback']} | lan {b['lan']}")
        return 0
    if a.show_latest:
        r = read_latest(log_dir)
        if not r:
            print("No scan has been run yet.")
            return 5
        print(report(r))
        return EXIT_CODES.get(r["verdict"], 5)
    try:
        r = run_scan(a.mode, log_dir, a.nmap, a.vulscan, quiet=a.quiet)
    except ScanBusy as e:
        print(f"Scan not started: {e}.")
        return 4
    print(report(r))
    return EXIT_CODES[r["verdict"]]


if __name__ == "__main__":
    sys.exit(main())