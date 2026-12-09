# 🛡 EverydayAI-Shield — AI Tool Security Monitor

[![CI](https://github.com/tony-tran-qa/everydayai-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/tony-tran-qa/everydayai-shield/actions/workflows/ci.yml)

A modular Windows security tool that monitors your laptop for threats
specific to AI tools: Claude, ChatGPT, MCP servers, Ollama, and Claude Code.

Designed to complement McAfee (not replace it) — focuses on AI-specific
attack surfaces McAfee doesn't know about.

---

## What It Checks

| Check | Severity | What it catches |
|-------|----------|-----------------|
| `mcp_package_integrity` | CRITICAL | Known compromised versions from the March 2026 Axios npm compromise (`axios@1.14.1`, `axios@0.30.4`, `plain-crypto-js@4.2.1`) in MCP server specs, global npm packages and project lockfiles; known-bad names and typosquats (e.g. `claud-code`, `cloude-code`); malicious postinstall hooks; MCP servers fetching unpinned packages |
| `env_secrets_exposure` | CRITICAL | API keys and tokens (Anthropic, OpenAI, GitHub, npm, AWS, Google, Slack formats) in .env files, PowerShell history, Windows Registry, environment variables, plaintext `.npmrc` / `.git-credentials` |
| `ollama_exposure` | HIGH | Ollama API reachable beyond this PC: bound to 0.0.0.0, `[::]` (IPv6 wildcard) or a LAN IP, or `OLLAMA_HOST` set to a non-loopback host in process/user/machine env |
| `mcp_injection_exposure` | HIGH | High-privilege MCP servers (shell, registry, file-write) left ON — see [MCP injection exposure](#mcp-injection-exposure-expected-status-off) |
| `mcp_baseline_drift` | HIGH | Any MCP package not on the approved list (lookalike Playwright packages are named as such), plus drift: changed version, new or changed dependencies, install scripts, same-version hash changes, `@latest` / version ranges — see [MCP baseline drift](#mcp-baseline-drift-pinned-versions-only) |
| `claude_code_permissions` | HIGH | `bypassPermissions` mode, unrestricted or wildcard shell allow rules, project-level hooks / `apiKeyHelper` / auto-approved MCP servers, `ANTHROPIC_BASE_URL` redirection, outdated Claude Code, admin-elevated sessions |
| `localhost_port_scan` | HIGH | ngrok tunnels, unexpected AI-spawned local services, 0.0.0.0 binding |
| `network_beaconing` | HIGH | AI processes connecting to paste/tunnel sites (pastebin, ngrok, webhook.site) |
| `suspicious_processes` | HIGH | Encoded PowerShell, persistence in scheduled tasks and registry Run keys |
| `browser_extension_audit` | MEDIUM | Extensions with clipboard read, debugger, native messaging, or <all_urls> permissions |
| `clipboard_exfil` | MEDIUM | Sensitive data (API keys, private keys, SSN, credit cards) in clipboard before pasting to AI |
| `ollama_activity` | MEDIUM | Unexpected Ollama inference activity, VRAM anomalies while idle, outdated Ollama version |

---

## MCP injection exposure: expected status OFF

**Expected state:** high-privilege MCP servers (e.g. Windows-MCP, filesystem,
desktop-commander, any shell/PowerShell/terminal server) are **disabled** unless a
specific session needs them, and disabled again afterwards.

**Why:** an MCP server runs with your full Windows user rights and no sandbox.
The risk is not the model deciding to do harm — it is **prompt injection**:
hidden instructions inside content the model reads (a web page, job posting,
email, PDF) are just more text in its context. With no high-privilege server
connected, the worst outcome is a bad answer. With one connected, the injected
text can run PowerShell, edit the registry or write files on this PC.

| Result | Meaning |
|--------|---------|
| PASS | No high-privilege MCP server enabled anywhere scanned |
| FAIL | At least one is enabled, configured, or auto-approved |

**Sources scanned:** Claude Desktop extension toggles
(`%APPDATA%\Claude\Claude Extensions Settings\*.json`, `isEnabled`), manual
`mcpServers` in the files listed in `mcp_paths`, Claude Code servers in
`~/.claude.json` (user and project scope), and Claude Code `permissions.allow`
rules that pre-approve a high-privilege server's tools (no human gate).

**Fix on FAIL:** Claude Desktop → Settings → Extensions → toggle the flagged
server off. Never choose "Always allow" for PowerShell / Registry / FileSystem
tools. The pattern list is configurable via
`checks.mcp_injection_exposure.high_privilege_patterns`.

## MCP baseline drift: pinned versions only

**Security scan assumption:** `mcp_baseline_drift` expects each approved MCP server to be pinned to a static, exact version (for example `@playwright/mcp@x.y.z`, installed from a committed lockfile). It records that version and its dependency hashes when you approve it, and warns on any later change. `@latest` and version ranges cannot be baselined and are flagged as unpinned. After an intentional upgrade, review the diff and run the approve script to update the baseline.

How it works (no network calls; everything is read from local files):

- Reads MCP servers from `mcp_paths` plus project-scoped `.mcp.json` files one level under each folder in `mcp_project_roots`.
- Only packages in `approved_mcp_packages` (default `["@playwright/mcp"]`) are baselined. Any other npm MCP package **FAILs**; one with "playwright" in its name is reported as a lookalike.
- **FAIL:** a package not on the approved list, or the approved package at the same `name@version` with a different integrity hash.
- **WARN:** all dependency drift (new / changed / removed dependency, or a dependency hash that changed at the same version; install scripts are named in the detail line), plus a changed version, a changed config entry, a server missing from the baseline, or an unpinned server.
- The baseline lives in `baseline/mcp_baseline.json` (git-ignored). The scan never creates or changes it. If it is missing, the check WARNs "no baseline, run approve".

```powershell
python approve_mcp_baseline.py --dry-run   # show what would be recorded
python approve_mcp_baseline.py             # review, confirm, write the baseline
```

Config keys: `approved_mcp_packages`, `mcp_project_roots`, and optionally `mcp_baseline_path`.

---

## Ollama exposure: expected status loopback only

**Expected state:** `netstat -ano | findstr 11434` shows only `127.0.0.1:11434`
(or `[::1]:11434`). The Ollama API has no authentication, so any other binding lets
anyone who can reach the port list, pull, delete and run models.

FAIL on: `0.0.0.0` (IPv4 wildcard), `[::]` (IPv6 wildcard), a LAN/public IP, or
`OLLAMA_HOST` set to a non-loopback value in the process, **user or machine**
environment (flagged before it takes effect on the next Ollama restart). A custom
port in `OLLAMA_HOST` is checked too.

---

## Quick Start

### 1. Install

```bash
# Option A: Run setup script
setup.bat

# Option B: Manual
pip install pystray Pillow pywin32
python everydayai-shield.py
```

### 2. Run GUI Dashboard
```bash
python everydayai-shield.py
```
- Runs in system tray (shield icon: green=clean, orange=warnings, red=issues)
- Click tray icon to open dashboard
- Auto-scans every 60 seconds (configurable)

### 3. Run as Windows Service (background, no window)
```bash
# Admin PowerShell required
python everydayai-shield_service.py install
python everydayai-shield_service.py start

# To stop
python everydayai-shield_service.py stop
python everydayai-shield_service.py remove
```

### 4. Run Headless (CLI/terminal)
```bash
python everydayai-shield_service.py
# Ctrl+C to stop
```

---

## Claude Code permission hygiene: no wildcard shell rules

`claude_code_permissions` WARNs on wildcard allow rules for shells and interpreters, for example `Bash(python -m pytest *)`. A wildcard lets Claude Code run any variation of that command without asking, and pytest executes arbitrary Python.

How it happened (2026-12-09): the test-fix loop produced `Bash(python -m pytest *)` in the project's `tests/.claude/settings.local.json`, most likely from the permission prompt's "don't ask again" option. It was replaced with the exact rule `Bash(python -m pytest --tb=short -q)`.

To avoid it:

- Allow exact commands only, or a fixed script such as `run_tests.bat`.
- For a fix loop that needs flexibility, grant the wildcard for one session with `claude --allowedTools`, which is not saved to `settings.local.json`.
- Answer permission prompts with "Yes" (once), not "don't ask again", then re-run the scan.

---

## Running as Administrator vs a normal user

Run the dashboard and the scan from a **normal (non-admin) PowerShell**. All 12 checks run without admin. `claude_code_permissions` deliberately **FAILs** when the session is elevated ("Current session is running as Administrator"), because Claude Code running as admin can modify system files. The scan cannot tell that you elevated on purpose, so launching the dashboard from an admin shell shows FAIL on that card.

| What | Run as | Notes |
|------|--------|-------|
| Dashboard / scan | Normal PowerShell | All 12 checks run; the Claude Code card can PASS |
| Regular tests | Normal PowerShell | The one admin-only test is skipped with an informative message |
| Admin-only test | Admin (`run_tests_admin.bat` in the tests folder) | Run only to verify that test |
| Windows service install | Admin | One-time step (`python everydayai-shield_service.py install`) |

Severity in `claude_code_permissions`: running as Administrator is an issue (FAIL). A wildcard shell/interpreter allow rule is a warning (WARN).

---

## Adding Custom Checks

1. Create `checks/check_<yourname>.py`
2. Implement the `run(config: dict) -> CheckResult` function:

```python
from engine import CheckResult

def run(config: dict) -> CheckResult:
    check_id = "my_check"
    severity = config.get("checks", {}).get(check_id, {}).get("severity", "MEDIUM")

    # Your logic here
    issues = []

    if issues:
        return CheckResult(
            check_id=check_id,
            status="FAIL",
            severity=severity,
            message=f"{len(issues)} issues found",
            details=issues,
            remediation="How to fix..."
        )

    return CheckResult(
        check_id=check_id,
        status="PASS",
        severity=severity,
        message="All clear"
    )
```

3. Add to `config.json` under `"checks"`:
```json
"my_check": {
    "enabled": true,
    "severity": "HIGH",
    "description": "What this check does"
}
```

4. Click **↺ Reload All Checks** in the dashboard → **+ Add Check** tab

---

## Configuration (`config.json`)

```json
{
  "scan_interval_seconds": 60,      // How often to scan
  "log_retention_days": 30,         // Log file rotation
  "checks": {
    "check_name": {
      "enabled": true,              // Toggle without deleting
      "severity": "HIGH"            // LOW / MEDIUM / HIGH / CRITICAL
    }
  },
  "suspicious_npm_packages": [...], // Add new known-bad packages here
  "suspicious_domains": [...],      // Add domains to block/alert on
  "mcp_paths": [...]                // Add MCP config locations to scan
}
```

---

## Architecture

```
EverydayAI-Shield/
├── everydayai-shield.py              # GUI + system tray (main entry point)
├── everydayai-shield_service.py      # Windows service wrapper / headless runner
├── engine.py                # CheckResult model, CheckRegistry, ScanEngine, Logger
├── config.json              # All configuration
├── approve_mcp_baseline.py  # Explicitly writes the MCP baseline (never run by the scan)
├── requirements.txt
├── setup.bat
├── checks/
│   ├── check_mcp_package_integrity.py    # Supply chain patterns (hooks, typosquats, unpinned)
│   ├── check_mcp_baseline_drift.py       # Lookalike packages + dependency drift vs approved baseline
│   ├── check_env_secrets_exposure.py     # Credentials in wrong places
│   ├── check_ollama_exposure.py          # Ollama network binding
│   ├── check_mcp_injection_exposure.py   # High-privilege MCP servers ON (prompt-injection reach)
│   ├── check_claude_code_permissions.py  # Claude Code CLI config audit
│   ├── check_localhost_port_scan.py      # Unexpected local services
│   ├── check_network_beaconing.py        # AI process outbound connections
│   ├── check_suspicious_processes.py     # Persistence mechanisms
│   ├── check_browser_extension_audit.py  # Chrome/Edge extension risks
│   └── check_clipboard_exfil.py         # Credential in clipboard warning
└── logs/
    └── everydayai-shield.log                      # Rotating daily log
```

---

## McAfee + EverydayAI-Shield: Division of Labour

| Threat | McAfee | EverydayAI-Shield |
|--------|--------|----------|
| Known malware signatures | ✅ | — |
| Ransomware behavior | ✅ | — |
| MCP supply chain packages | ❌ | ✅ |
| Ollama network exposure | ❌ | ✅ |
| Prompt-injection reach via MCP | ❌ | ✅ |
| Claude Code config risks | ❌ | ✅ |
| API keys in clipboard/env | ❌ | ✅ |
| ngrok tunnels | Partial | ✅ |
| Browser extension audit | ❌ | ✅ |
| AI process beaconing | Partial | ✅ (AI-focused) |

---

## Log Location

`EverydayAI-Shield/logs/everydayai-shield.log` — rotates daily, 30-day retention by default.
Open from dashboard: **Live Log** tab → **Open Log File**.

---

## Requirements

- Windows 10/11
- Python 3.11+
- Optional: `pystray` + `Pillow` for tray icon
- Optional: `pywin32` for Windows service mode
