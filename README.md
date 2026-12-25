# 🛡 EverydayAI-Shield — AI Security Monitor Tool

[![CI](https://github.com/tony-tran-qa/everydayai-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/tony-tran-qa/everydayai-shield/actions/workflows/ci.yml)

A modular Windows security tool that monitors your laptop for threats
specific to AI tools: Claude, ChatGPT, MCP servers, Ollama, and Claude Code.

Designed to complement your antivirus (not replace it) — focuses on AI-specific
attack surfaces a general antivirus doesn't know about.

---

## Purpose and direction

Shield and Handler share one goal: **AI-centric protection and security**.
Shield is the **protect** side: it scans this machine for AI-specific gaps and vulnerabilities and tells you how to close each one. Its companion, EverydayAI-Handler (a separate companion project), is the **investigate and build** side: dynamic investigation, scheduling and a development bench that produces the evidence and the new detections and risk signatures Shield acts on. See [Product purpose and direction](docs/PRODUCT_DIRECTION.md) for the shared goal, how the two work together, risk signature mapping and the direction.

## What It Checks

| Check | Severity | What it catches |
|-------|----------|-----------------|
| `mcp_package_integrity` | CRITICAL | Known compromised versions from the March 2026 Axios npm compromise (`axios@1.14.1`, `axios@0.30.4`, `plain-crypto-js@4.2.1`) in MCP server specs, global npm packages and project lockfiles; known-bad names and typosquats (e.g. `claud-code`, `cloude-code`); malicious postinstall hooks; MCP servers fetching unpinned packages |
| `env_secrets_exposure` | CRITICAL | API keys and tokens (Anthropic, OpenAI, GitHub, npm, AWS, Google, Slack formats) in .env files, PowerShell history, Windows Registry, environment variables, plaintext `.npmrc` / `.git-credentials` |
| `ollama_exposure` | HIGH | Ollama API reachable beyond this PC: bound to 0.0.0.0, `[::]` (IPv6 wildcard) or a LAN IP, or `OLLAMA_HOST` set to a non-loopback host in process/user/machine env |
| `mcp_injection_exposure` | HIGH | High-privilege MCP servers (shell, registry, file-write) left ON — see [MCP injection exposure](#mcp-injection-exposure-expected-status-off) |
| `mcp_baseline_drift` | HIGH | Any MCP package not on the approved list (lookalike Playwright packages are named as such), plus drift: changed version, new or changed dependencies, install scripts, same-version hash changes, `@latest` / version ranges — see [MCP baseline drift](#mcp-baseline-drift-pinned-versions-only) |
| `claude_code_permissions` | HIGH | `bypassPermissions` mode, unrestricted or wildcard shell allow rules, project-level hooks / `apiKeyHelper` / auto-approved MCP servers, `ANTHROPIC_BASE_URL` redirection, outdated Claude Code, Claude running as Administrator |
| `security_bulletins` | HIGH | A published weakness concerns this PC: checks that came from Microsoft, CISA or OSV bulletins, or from you, and that you switched on. See [Security bulletins](#security-bulletins-does-a-new-weakness-concern-this-pc) |
| `house_rules` | MEDIUM | Did an AI agent do something you told it never to do? Your standing rules as patterns over commits and logged commands. See [House rules](#house-rules-did-the-ai-keep-to-them) |
| `pc_settings` | MEDIUM | Disk encryption, Secure Boot, protection of the sign-in process, Remote Desktop and other Windows settings. See [PC settings](#pc-settings-is-the-ground-under-the-ai-tools-firm) |
| `windows_accounts` | HIGH | A new administrator, a new Windows account that is switched on, or a new person who may use Remote Desktop. The first scan writes down who is there; a new one is accepted on the card with a reason |
| `own_signature` | HIGH | Something in the book of what you signed with your PIN, finger or face is not from you, or is missing, or Windows does not hold your key. SKIP while you have none. See [Your own signature](docs/OWN_SIGNATURE.md) |
| `own_files` | HIGH | A file in which Shield keeps what you accepted, acknowledged or switched was changed, and not by Shield: another program, or you with an editor. The card names what was changed, and can put it back. Watched while the window of Shield runs |
| `command_approvals` | MEDIUM | Did every command of an AI tool that needed your approval carry a valid one? Compares what Windows logged in the last 24 hours with your approvals log, and shows which chat gave a command, in its own words. It says "Not fully checked" when that log stands still or has a hole. See [AI Evidence](ai_evidence/README.md) |
| `product_notes` | MEDIUM | Sign-And-Recognize: a product of yours signs what it does, so another check does not have to guess. Reports a product that asks for it, and a permit that is not the one you signed. See [Sign-And-Recognize](docs/SIGN_AND_RECOGNIZE.md) |
| `project_undo` | LOW | Shows what changed in your project folders since your starting point, and puts a file back when you say so. Off until you switch it on. See [Undo](#undo-what-did-the-ai-change-and-can-i-put-it-back) |
| `mcp_tool_changes` | HIGH | An MCP server changed its tools or their descriptions after you accepted them. See [MCP tools](#mcp-tools-did-a-server-change-them-after-you-approved-it) |
| `agent_gate_hooks` | HIGH | The agent gate's hooks were connected to Claude Code and one is gone, cannot work any more, or is switched off by a setting. SKIP while the gate was never connected. See [Agent gate hooks](#agent-gate-hooks-is-the-gate-still-connected) |
| `tool_gate` | HIGH | The gate in front of an MCP server (for example the Windows tools) can be gone around, or, while it only watches, a call ran that needed your yes. SKIP while there is none. See [gate/README.md](gate/README.md) |
| `ai_login_files` | HIGH | Another account on this PC can read or change the files where AI tools (Claude, Codex, Gemini CLI, Cursor and others) keep their sign-in, or such a file is in a synced folder or on a network drive. Never opens the files. See [AI login files](#ai-login-files-who-else-can-open-them) |
| `agent_instructions` | HIGH | A file that tells AI agents what to do (CLAUDE.md, AGENTS.md, Cursor and Copilot rules, skills, commands) holds hidden text, a line that asks for something harmful, or changed for all your projects. See [Agent instruction files](#agent-instruction-files-what-are-your-ai-agents-told) |
| `project_safety` | HIGH | Many files vanished from a project folder within an hour, its git history is gone, or work was not committed or pushed for days. See [Project safety](#project-safety-what-if-an-ai-deletes-your-work) |
| `ai_service_block` | MEDIUM | An AI service you do not use and want cut off from the network (Ollama by default) is not blocked by Windows Firewall, or runs although you blocked it. You block and unblock in the Configure tab. See [Blocking AI services](#blocking-ai-services-you-do-not-use) |
| `localhost_port_scan` | HIGH | ngrok tunnels, unexpected AI-spawned local services, 0.0.0.0 binding |
| `nmap_health` | HIGH | Heartbleed / weak TLS (1.0, 1.1, 3DES), expiring certificates, CVE matches, and ports that are new compared with an approved baseline, found by scanning this PC with Nmap — see [Nmap health](#nmap-health-scans-this-pc-and-reports-a-verdict) |
| `network_beaconing` | HIGH | AI processes connecting to paste/tunnel sites (pastebin, ngrok, webhook.site); also compares with the site names this PC looked up. A connection that a product of yours signed for is shown as known |
| `suspicious_processes` | HIGH | Encoded PowerShell, persistence in scheduled tasks and registry Run keys |
| `browser_extension_audit` | MEDIUM | Extensions with clipboard read, debugger, native messaging, or <all_urls> permissions. One that you know is accepted on the card with the rights it has now |
| `clipboard_exfil` | MEDIUM | A key, a password, a card number, an SSN or a Canadian SIN in the clipboard, before it is pasted into an AI. Only the kind is shown. Not checked while the PC is locked |
| `ollama_activity` | MEDIUM | Unexpected Ollama inference activity, VRAM anomalies while idle, outdated Ollama version |
| `claude_desktop_update` | MEDIUM | Claude Desktop updated (installed version changed) or quit to update and did not finish; WARN until you press Acknowledge, then PASS. See [Claude Desktop updates](#claude-desktop-updates-warn-until-you-acknowledge) |
| `ai_activity_chain` | HIGH | The AI Activity log kept by EverydayAI-Handler was edited, shortened or had rows added by hand (hash chain, read-only). See [AI Activity log chain](#ai-activity-log-chain-fails-on-an-edited-log) |
| `ai_sanity` | HIGH | A signature found something in the AI Activity log (a tunnel started, a fetched script piped into a shell, an assistant's MCP config rewritten, security tooling switched off, a log source gone silent ...). See [AI sanity check](#ai-sanity-check-signatures-over-the-ai-activity-log) |
| `security_baseline` | HIGH | Nothing is actively protecting this PC (Defender passive or off and no other antivirus on), Defender Tamper Protection off, old Defender signatures, a product reporting itself out of date, a Windows Firewall profile off. See [Security baseline](#security-baseline-is-something-actually-protecting-this-pc) |
| `ai_binary_signatures` | HIGH | A program an AI tool relies on (the assistants' own executables, node, python, git, the shells, ollama, any .exe an assistant's command named) has a changed signature, a changed signer, changed content with an unchanged version, or is unsigned. See [Binary signatures](#binary-signatures-are-the-programs-ai-tools-run-the-genuine-ones) |
| `download_gates` | MEDIUM | A Windows protection that stops bad downloads and email attachments is switched off: the Mark of the Web policy (attachments no longer tagged), SmartScreen, and, while Defender is the active antivirus, its cloud protection, block at first sight, scanning of downloaded files and attachments. Attack surface reduction (ASR) rules are listed as notes. See [Download gates](#download-gates-are-the-protections-against-bad-downloads-switched-on) |
| `download_guard` | HIGH (off by default) | A file that landed in a download folder looks wrong: a program or script from the web, a name that hides the real type, a disk image or macro document from the web, a broken digital signature. Alert only: nothing is blocked, moved or sent anywhere. See [Download guard](#download-guard-what-landed-in-your-download-folders-off-by-default) |
| `python_packages` | MEDIUM (off by default) | A Python library Shield depends on changed by itself (upgraded, downgraded, added or removed since the last scan), is older than `requirements.txt` asks, or (optional audit) has a published vulnerability. Alert only: installs nothing. See [Python libraries](#python-libraries-did-a-dependency-change-or-get-a-known-vulnerability-off-by-default) |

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
| WARN-RISK | Every finding is one you have accepted and the acceptance has not expired |
| FAIL | At least one is enabled, configured, or auto-approved, and not accepted |

**Sources scanned:** Claude Desktop extension toggles
(`%APPDATA%\Claude\Claude Extensions Settings\*.json`, `isEnabled`), manual
`mcpServers` in the files listed in `mcp_paths`, Claude Code servers in
`~/.claude.json` (user and project scope), and Claude Code `permissions.allow`
rules that pre-approve a high-privilege server's tools (no human gate).

**Accepting a risk you use on purpose.** Add it to `baseline/accepted_risks.json` (git-ignored, so a clone accepts nothing):

```json
{"accepted": [{"check": "mcp_injection_exposure", "finding": "<the finding line exactly as the card shows it>", "expires": "2027-03-17"}]}
```

The dashboard shows `WARN-RISK` (orange) while only accepted findings are present. A different server, any other `FAIL`, an expired date or an unreadable file shows red. Auto-approval rules cannot be accepted.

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

## Dashboard view: grouped by status

The Dashboard lists the checks in **groups by status**, worst first: `FAIL`, `ERROR`, `WARN-RISK`, `WARN`, `PASS`, `SKIP` (an unknown status goes last). Each group has a header with the status badge and how many checks it holds; inside a group the highest severity comes first, then the name, so the order does not change between scans. The rows of a group are indented under its header. A slim bar above the list holds the **Show:** drop-down on the left and a count line on the right (for example `22 checks: 1 WARN-RISK, 5 WARN, 16 PASS`).

- **Folding:** click a group header (or press Enter or Space on it) to fold or open it. The status badge of a group is drawn as a raised button (3-D edge, lighter on hover, sinks when pressed) so it reads as clickable; the badges inside the rows stay flat. `PASS` and `SKIP` start folded, so the list opens on what needs attention; a folded group keeps its header and count, so nothing is hidden silently. Your choice is remembered in `config.local.json` (`dashboard_view.collapsed`, git-ignored; `config.json` is never written for it).
- **Show: drop-down:** `Show All`, `Needs attention` (everything except `PASS` and `SKIP`), then each status with its count, for example `WARN (5)`. Choosing one status shows only that group, open. The last choice is remembered too (`dashboard_view.filter`); while a filter is active the count line says so (`... | filter: WARN, 5 shown`), and a remembered status that no longer occurs falls back to `Show All`.
- **At start** the window is drawn first and the scan starts after that. Cards appear as the checks finish, the quick ones first, and the line on the right says how many are done. The status badge, the tray icon and the Acknowledge buttons follow when the first scan is complete.
- **Details:** **Show details** opens what the check found. A long list shows the first 15 lines and then **Show all (n more)**, so nothing is left out without saying so. **Copy details** puts the whole card on the clipboard as text: status, message, every detail line and the remediation.
- **What this card means:** the last part of **Show details**, on every card: what the check looks at, what each colour means for it, what you do, and what its own button does. The line for the colour of now is marked. The texts are data: `card_help.toml`, one block per check.
- **Not affected:** the status badge in the header, the tray icon and `Ack-All` always use every result, whatever is shown. A scan redraws the list and keeps your filter and folded groups.
- Revert: open every group and choose `Show All` (or delete the `dashboard_view` block in `config.local.json`). Rules and logic: `dashboard_view.py` (no window code, unit tested); the log gets one line per filter change and per fold change.

## Configure tab: grouped by severity

The Configure tab lists the checks in **groups by severity**, worst first: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` (an unknown severity goes last). Each group has a header with a severity badge and "n checks, m enabled"; inside a group the checks are sorted by name, indented under the badge. A disabled check has a greyed name. Each row keeps its **Enabled** box, and the scan interval and **Save & Apply** stay on the title line.

- **Folding:** click a group header (or press Enter or Space on it) to fold or open it; the badge is a raised button. Nothing is folded by default, because this page is for changing switches. Your choice is remembered in `config.local.json` (`config_view.collapsed`, git-ignored; `config.json` is never written for it).
- **Show: drop-down:** `Show All`, `Enabled`, `Disabled`, then each severity with its count, for example `HIGH (9)`. Choosing one severity shows only that group, open. The last choice is remembered (`config_view.filter`); a remembered value that no longer exists falls back to `Show All`.
- **Search:** type part of a check's name or description (any case; every word must match). Matching checks are shown in open groups; Escape clears the box. The search text is not saved.
- **Count line:** `26 checks, 24 enabled`, plus `| showing 5` while a filter or a search is active. Clicking a switch saves it at once and updates the counts; the row stays where it is until you change the view, so it does not vanish from an `Enabled` or `Disabled` view under the mouse.
- Revert: open every group and choose `Show All` (or delete the `config_view` block in `config.local.json`). Rules and logic: `config_view.py` (no window code, unit tested); the log gets one line per filter change and per fold change.

## AI Evidence tab: did you really say that?

When an AI tool acts with your permission, it writes down what you said: a numbered approval with your words, the kinds of action it covers and an end time (`python -m ai_evidence.give`). This tab lets you check those lines yourself.

- **The list** shows the numbered approvals, newest first: number, time, active or ended, your words, what they cover, for which project, and which program wrote them down.
- **Shield checks what it can by itself.** Under each line stands what Windows' own log says: how often it was used, and whether each time was after your yes, for this kind of action, in time and not too often. When an approval was used for something else, the line says **DIFFERS** and what it was. It stays under To check, also after you signed it, until you press **I know about it** here or accept the command on the card `command_approvals`.
- **What Shield cannot check:** whether you really said the words. The chat is not on this PC. Only your answer or your signature makes it stronger.
- **Fewer lines from the start:** on the card `command_approvals`, **Sign what a chat may do...** covers the deletes and stops of a chat inside the limits you sign. Such a command needs no line here at all.
- **You do not have to answer.** Shield works the same; a line without an answer simply counts as *reported*, the weakest kind of evidence.
- **Show:** To check, Confirmed, Signed, Disputed or All, each with its count. The page opens on **To check**, so a line you answered leaves the list. Lines are grouped by day: today is open, older days are folded, and a click opens or folds one.
- **I said this** confirms the line. In the AI Evidence Report it then counts as *confirmed*.
- **Sign (N)...** opens the one window for all signatures: what waits here, and what waits on other cards (what a chat may do, products, your scheduled tasks). See [One window, one PIN](#one-window-one-pin). A signed line says "these are my words" and counts as *signed*, the strongest kind. When it is changed later, it says CHANGED, the card `own_signature` turns red, and it does not count any more.
- **Asked and answered in Shield:** an AI tool can put its question to Shield instead of the chat (`python -m ai_evidence.ask`). Within seconds the window for all signatures opens and shows what it wants to do, why, how often, and exactly the command. When you sign it, Shield writes the approval, and the tool gets its number. It counts for that one command and for no other. **No** needs no PIN. A question that nobody answers is gone after an hour.
- **I didn't say this** (asks first) disputes it: you did not say it, or you meant something else. Actions that rest on it are then shown as not approved. It does not undo what was done. You can change your answer; the newest one counts.
- **Make report...** asks for a project folder and makes the AI Evidence Report for the last 30 days (see `ai_evidence/README.md`). **Open report** shows it. It runs only when you press the button, stays on this PC and changes nothing in the project.
- **Recovery sheet** makes and opens one page to print: what to do, in the right order, when the sign-in of an AI tool may be stolen. See [Recovery sheet](#recovery-sheet-if-an-ai-login-may-be-stolen).
- Your answers are added to the approvals log. No line is ever changed or removed, and an answer here gives no program a permission.
- If the approvals log was changed outside the program, the tab says so and shows no approvals. Files: `evidence_tab.py` (the page), `evidence_view.py` (the logic).

## One window, one PIN

Whatever waits for your signature, on any card, is in one list. It opens with **Sign (N)...** on the AI Evidence tab, and with the button of a card that has something to sign: **Sign what a chat may do...**, **Sign my tasks...** and **Recognize a product...** all open the same window, with their own lines on top.

- **Click a line** to read all of it: what is signed, what it changes, and what still asks you afterwards.
- **Ticked from the start** is what only confirms something that is so already: words that were used as they say, or a task that your settings allow. **Not ticked** is what allows something new, and what does not add up. Read it first.
- **Sign the N ticked...**: Windows asks for your PIN, finger or face once for all of them. When one of them changed after you saw it, nothing is signed.
- **No** takes a question away. A chat can ask again; a product is asked about again when it wants something else.
- **Signed, and it counts now** lists what you allowed. **Take back** ends it at once and needs no PIN, because less is allowed afterwards.

It needs a key first: **Make my signature** on the card `own_signature` (see [Your own signature](docs/OWN_SIGNATURE.md)). Files: `to_sign.py` (the common form; a new check takes part with five short functions), `sign_window.py` (the window), `beside.py` (work that takes a moment, beside the window).

## Recovery sheet: if an AI login may be stolen

Several research teams reported malware in 2026 that collects the sign-ins of AI tools. A new password alone does not always end a session that somebody already holds, and in that moment nobody wants to search six help pages.

- Press **Recovery sheet** in the **AI Evidence** tab, or run `python recovery.py`. The page is saved as `%USERPROFILE%\EverydayAI\recovery\recovery-sheet.html`. **Print it before you need it.**
- It holds the order of the steps, then a card per account: Claude, OpenAI, GitHub, Google, Cursor, Cline and Continue. The accounts with signs of use on this PC come first.
- Each card has links to the official pages and the date its steps were checked. After 180 days it says that they may have changed.
- Shield only looks whether certain files are there. It never opens one, and the page holds no account name and no key. Shield signs nothing out and sends nothing; you do the steps.
- The accounts are data (`recovery.toml`); copy a block to add your own.

## Acknowledge All

The **Ack-All** button (far right of the header, next to the status badge, with the number of checks it will clear) replaces pressing Acknowledge or Reviewed on each card. After you confirm the list it shows, it:

- acknowledges every waiting `WARN` on a check that has an Acknowledge button (for example `claude_desktop_update`), and
- marks the earlier `WARN` and `WARN-RISK` findings in `history\findings_history.csv` as reviewed, and a `FAIL` or `ERROR` that is over: a later scan found it gone. The question names each of them.

A `FAIL` or `ERROR` that is still there is never changed by this button; review it on its card. The button is greyed out when nothing is waiting. Exactly what the question showed is marked, also when a scan finishes meanwhile. Each acknowledgement is a line in the Shield log.

## Claude Desktop updates: WARN until you acknowledge

`claude_desktop_update` tells you when Claude Desktop updated, or tried to and did not finish. Both stay `WARN` (amber) until you press **Acknowledge** on the card, which turns it `PASS` (green).

| Case | How it is detected | Card text |
|---|---|---|
| Update succeeded | The installed version changed (read from the per-user package registry, read-only, no process started) | `Claude Desktop UPDATED: A -> B` |
| Update did not finish, signal 1 | The app's log shows it quit to update, and after `fail_after_minutes` (default 30) the installed version is unchanged | `Claude Desktop update DID NOT FINISH ... the app quit to update at ...` |
| Update did not finish, signal 2 | Windows' app-deployment log (events 855, 658, 638, 603, 401, 404, 678) shows an install or update of a version **higher than the installed one**, and after `fail_after_minutes` the installed version is still lower | `... Windows tried to install X at ... (deployment events ...) but the installed version is still Y` |

- If both signals fire for the same installed version you get one card with both reasons. If a failed update finishes later, an `UPDATED` warning is added next to the `DID NOT FINISH` one.
- Why "higher than installed": after a good update Windows logs "failed" errors (0x80073D06, 427) while it retries the **old** version. Those events name a version that is not higher than the installed one, so they are not counted. An update that is only staged and waiting for the app to close is counted once it has waited `fail_after_minutes`.
- The first run only records the current version and the query time (no warning, nothing from before it is judged).
- Cost per scan (measured 2026-12-17): one registry read, the new bytes of the app log (64 KB at most), and one read-only PowerShell query of the deployment log for events newer than the last scan, about 0.5 s including starting PowerShell, hidden window. Nothing is written unless something changed. If the query fails, the next scan asks again from the same point.
- Tracking and traceability: `history\claude_update_state.json` (local, git-ignored) keeps the version seen, the versions list, open deployment targets, waiting items and every acknowledgement with its time. Each detection and each Acknowledge is a line in the Shield log. The check never changes anything on the PC.
- Revert: set `"enabled": false` for `claude_desktop_update` in `config.json`. To start over, delete the state file (the next run records the current version again).
- Settings (config.json, `claude_desktop_update`): `package_name`, `log_path`, `attempt_pattern`, `fail_after_minutes`, `state_file`.

## AI Activity log chain: FAILS on an edited log

`ai_activity_chain` reads the day files of the AI Activity log that EverydayAI-Handler keeps (`ai-activity-YYYY-MM-DD.jsonl` and `chain-heads.json`) and checks that every stored row still follows the row before it. It is `FAIL` when a row was edited, removed or added by hand, a line is unreadable, the end of a day file was cut off, or a day file is gone and the Handler's own clean-up did not delete it; `WARN` when no row has a chain value yet (the Handler has not run since it got the feature) or `chain-heads.json` is damaged; `SKIP` when the folder has no day files.

- Read-only: it opens the newest `max_files` day files and the heads file and writes nothing. The chain code is `logchain.py`, the same file the Handler writes the chain with (kept identical by the shared-kit drift check).
- Accepting a break: press **Check and accept...** on the card, or **Accept breaks** in the Handler's AI Activity tab. Either way the acceptance is stored in `chain-heads.json`, so this check passes again; a later, different change is a new break.
- Cost per scan: a day file that has not changed (same size, same modification time, same heads entry) is not read again for `max_cache_age_seconds` (default 21600 = 6 hours; 0 = read everything every scan). The first scan after the Shield starts reads every day file in the window; after that a scan reads today's file and anything touched. Estimate from a synthetic measurement (0.5 s to verify 20,000 rows): about 0.1 s per day file of 4,000 rows, so the first scan over 180 day files is about 18 s and later scans well under a second. Not measured on the real folder or inside the running Shield.
- Revert: set `"enabled": false` for `ai_activity_chain` in `config.json`.
- Settings (config.json, `ai_activity_chain`): `activity_dir` (default `%USERPROFILE%\EverydayAI-Handler\ai-activity`, the Handler's default; set it to the folder the Handler's Activity folder setting points at, and do not commit that change), `max_files` (default 200: the Handler's 180-day retention plus a margin), `max_cache_age_seconds` (default 21600), `severity`.

## AI sanity check: signatures over the AI Activity log

`ai_sanity` runs the shared `ai_sanity` package (a folder of the same name in this repository: Python files plus one TOML file per signature) over the day files that EverydayAI-Handler keeps, and turns the result into a `CheckResult`. The signatures are data, so adding or tuning one does not touch this check. See `ai_sanity\README.md` for the engine, the signature format and the compatibility contract.

- Status: `FAIL` on a finding with severity high, or when a signature file no longer matches `signatures\MANIFEST.sha256`; `WARN` on medium/low findings or when the run could not look at everything ("NOT FULLY CHECKED": a signature had no rows from its input source, rows did not fit the record layout); `PASS` when every signature ran and none matched (accepted findings are counted); `SKIP` when the folder has no day files; `ERROR` when the engine could not run.
- Each finding is one line in the details (`[!]` high, `[~]` other) and one row in the findings history. Repeats of the same command are grouped into one line with a count. A finding names the day file, row and record id; it never contains command text.
- Accepting a finding: in the Handler, AI Activity tab, **Run sanity check**, select it, **Accept this command...** (needs a reason). The line goes to the Handler's allowlist; this check reads that file, so the next scan treats the command as accepted and counts it. Delete the line to stop accepting it. A finding that is not one command (something was switched on or off, several lines together, rows that could not be read) can be **explained** the same way: Shield leaves out this event, not the next one. These are in `history\ai_sanity_known.json` (local, never committed).
- **What Shield can prove to be harmless, it does not ask** (`ai_proof.py`). It accepts only evidence, never the fact that the command came from your own account or tool. **S09**: the AI settings file that the command names was not changed since, so it was only read. **S01**: the extension that was switched on or off is one whose risk you accepted (`accepted_risks.json`), and the date has not passed. **S19**: the first download tool was not started, its name was only text. **S02**: no Windows PowerShell was started while its log was silent. In any doubt the finding stays, and severity high always stays. The details list each cleared finding with its proof, and every scan looks again. S19 and S02 need an EverydayAI-Handler that stores `processes` in its `state.json`. **Check and accept...** on the card in the Shield does the same without the Handler (`review.py`, `review_window.py`): it shows each command once with its full text, asks for a reason and adds the same kind of line. A finding about several lines together, or about a change of state, is shown but cannot be accepted.
- Read-only. A run over an unchanged folder is not repeated (the result is kept until a day file or the allowlist changes, or `max_cache_age_seconds`).
- Cost per run, measured on Python 3.14 over 7 day files (14.5 MB, 21,333 rows): about 5.7 s of one core and 26 MB peak Python memory. Default `max_files` is 3, which is estimated at about 2.5 s per run. The Handler appends to today's file all day, so the run repeats about every scan interval (180 s): estimated 1 to 2 % of one core on average. Not measured inside the running Shield; the cached path costs 0.13 ms (fingerprint of the day files).
- `ai_activity_chain` watches the log itself.
- Revert: set `"enabled": false` for `ai_sanity` in `config.json`.
- Settings (config.json, `ai_sanity`): `activity_dir` and `allowlist_file` (defaults are the Handler's own under `%USERPROFILE%\\EverydayAI-Handler`; set them to where the Handler's settings point, and do not commit that change), `max_files` (default 3), `max_cache_age_seconds` (default 900; 0 = run every scan), `severity`.
- Packaging: pure Python plus the `ai_sanity\signatures` data folder; for PyInstaller add `--add-data "ai_sanity/signatures;ai_sanity/signatures"` (details in `ai_sanity\README.md`). The package has no settings file of its own.
- Updating the package: change it in the UI style template, test it there, then copy the whole folder into the Handler and here. `check_ui_drift.py <app folder> --strict` (in the template) reports any difference. Never edit this copy.

## Agent gate hooks: is the gate still connected?

The agent gate (`gate/README.md`) sees what an AI agent does only while its hooks stand in Claude Code's settings. `agent_gate_hooks` reads those settings at every scan and never changes them.

- **WARN** when a hook that was connected is gone; runs a missing file, a missing program or a copy of the gate in another folder; looks at some tools only; or is switched off by `disableAllHooks` (also in a project's own settings) or `allowManagedHooksOnly` (managed settings).
- **WARN** too when a line in the gate's own logs of the last 14 days (`log_days`) was edited, removed or added by hand; it names the file and the line.
- It stays WARN until the hook is back. If you took it out yourself, press **Acknowledge**: that problem is then a note, and the check warns again if the hook comes back and disappears later.
- **SKIP** while the gate was never connected on this PC. The three answer hooks are optional.
- What was connected is remembered in `history\agent_gate_hooks.json` (local, git-ignored). A change shows at the next scan, not at the moment it is made.
- Revert: set `"enabled": false` for `agent_gate_hooks`.

## AI login files: who else can open them?

AI tools keep their sign-in tokens and their MCP server connections in files at well-known places in your user folder. `ai_login_files` looks at the **permissions** of these files. It never opens one, and no message shows anything from inside.

- **WARN** when another account on this PC can read or change such a file, or owns it, or when the file is in a synced folder (OneDrive) or on a network drive. To repair it, take the other accounts out in the file's Properties, Security tab, or press **Acknowledge** if it is meant to be so; the check warns again when a new problem appears.
- **PASS** when only you, Windows itself and administrators can open them. **SKIP** when none of these files is there. **ERROR** when permissions could not be read.
- **Scope:** permissions and places. Finding malware is the job of your antivirus; `security_baseline` checks that one is on.
- Looks for: Claude Code, Claude Desktop, Codex, Gemini CLI, Cursor, VS Code (Copilot and other AI extensions), Cline, Continue. Add your own places with `extra_files` and other synced folders with `synced_folders`.
- Revert: set `"enabled": false` for `ai_login_files`.

## Agent instruction files: what are your AI agents told?

AI agents do what their instruction files say. If somebody changes one, or hides an instruction in it, the agent follows it, and an antivirus sees only a text file. `agent_instructions` reads these files on this PC: in your user folder (they count for every project), in the projects Claude Code knows, in the folders above them, and in your own list (`folders`).

- **FAIL** when a file holds text no editor shows: Unicode tag characters, characters that turn the reading direction, or long runs of zero-width characters. This cannot be acknowledged; delete the line and type it again.
- **WARN** when a line asks for something an instruction file has no reason to ask: ignore earlier instructions, keep something from you, run a script straight from the web, send keys to a web address, skip the permission questions, run an encoded command. **WARN** too when a file that counts for all projects is new, changed or gone. Press **Acknowledge** if it was you.
- A change in one project is a note. Set `warn_on_project_changes` to `true` to make it a WARN.
- **Private:** the text stays in the file. A finding names the file, the line number and the rule. Hashes are kept in `history\agent_instructions.json` (local, git-ignored).
- Files looked at: `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, `.github/instructions`, and rules, skills, agents, commands and output styles under `.claude`.
- Revert: set `"enabled": false` for `agent_instructions`. Leave single files out with `ignore_files`.

## Project safety: what if an AI deletes your work?

An AI agent with permission to change files can also delete them, by mistake or because a hidden instruction told it to. `project_safety` tells you soon after it happens, and tells you before that which work could not be brought back.

- **WARN when files vanish:** 20 or more files and at least 10% of a folder within an hour (`vanished_files`, `vanished_percent`). The card names the place and says how many git can bring back. Files that were moved inside the folder, or that a commit or another branch took away, do not count.
- **WARN when a whole folder or its git history** (`.git`) is gone.
- **WARN when work is only on this PC:** changed or new files that were not committed, or commits that were not pushed, for 3 days (`work_days`).
- It stays WARN until the files are back, the work is saved, or you press **Acknowledge**. Later work warns again.
- **Folders:** Shield's own project folder is always looked at. Add yours to `folders` in `config.local.json`, for example `{"checks": {"project_safety": {"folders": ["C:\\Work\\MyProject"]}}}`. A folder that holds several projects works too. Folders that tools make again (`node_modules`, `.venv`, caches) are left out; add names with `skip_folders`.
- **Read-only:** it counts files by name and size and asks git for its state. It opens none of your files, and never deletes, restores, commits or pushes. File names are kept in `history\project_safety.json` (local, git-ignored).
- "Not committed" compares sizes and times, not content. After a tool only touched a file, run `git status` once in the folder; git then notices that nothing changed.
- Revert: set `"enabled": false` for `project_safety`.

## House rules: did the AI keep to them?

You tell an AI agent "never put your name in my commits" or "never force a push". `house_rules` looks whether it was done anyway. No AI is asked: a rule is a pattern, so the same work always gives the same answer.

- **Looked at:** the text of the last 200 commits in your project folders (the folders of `project_safety`), and, only when you set `"read_activity_log": true`, the commands in the AI Activity log of EverydayAI-Handler (newest 3 days, `max_files`).
- **Rules that come with it** (`house_rules.toml`): an AI tool named as author of a commit, a forced push, skipped commit checks (`--no-verify`), and thrown away work (`git reset --hard` and the like).
- **Your own** go in `%USERPROFILE%\EverydayAI\house_rules.toml`, one block each. The same `id` replaces a rule, `on = false` switches it off:

      [[rule]]
      id = "no-installs"
      look = "commands"
      never = '{CMD}pip3?\s+install'
      unless = 'approval A-\d{4}'
      title = "Something was installed without a yes"

- **WARN** names the commit or the line in the log, never the text. **Acknowledge** when you have seen it. A damaged rules file is an **ERROR**.
- The log also holds commands that you typed. A rule that cannot be written as a pattern cannot be checked here.
- Revert: set `"enabled": false` for `house_rules`.

## Undo: what did the AI change, and can I put it back?

`project_undo` keeps the earlier content of your project files, so a change can be looked at and taken back, whoever made it: an AI agent, a program or you. It works for files that were never committed, and for changes an agent made with a command.

It is **off** until you switch it on in the Configure tab, because it keeps copies of your project files on this PC.

1. Before an AI agent starts, press **Start from now** (under **Show details** on a green card).
2. Afterwards press **Look at the changes**. One page per file: the lines before (`-`) and now (`+`), and between which two scans it changed.
3. **It is fine**, or **Put it back**.

- **Known changes are not listed one by one:** a file that is now, byte for byte, what you pushed or what your last commit holds is explained by your git history. The card counts those with the commit, and names only the rest. In a settings file (`.json`), which often holds values of your own, every changed setting is compared by itself, and only the names of those that no commit holds are shown. The window shows the rest first. This says what the content is, not who typed it.
- **Folders:** the same as for `project_safety` (its `folders` and `skip_folders`).
- **Every scan** compares sizes and times and reads only files that are new or changed.
- **Nothing is put back by itself.** A file is put back only while it still is what the page showed; if you worked on it since, it is left alone. What it held is kept first, so putting back can be undone too. A new file is moved to the undo folder, never deleted.
- **Not copied, only listed:** files with a name that can hold keys or passwords (`.env`, `*.pem`, `*token*` and so on), and files over 5 MB. **Left out:** what git ignores, and folders that tools make again.
- **Without the window:** `python -m undo`, `python -m undo versions <file>`, `python -m undo put-back <file> <version>`.
- **Size:** `%USERPROFILE%\EverydayAI\undo`, at most 30 days (`keep_days`) and about 300 MB (`keep_mb`), oldest first. The starting point and the newest look always stay. It is on the same disk as your work, so it is no backup.
- Revert: set `"enabled": false` for `project_undo` and delete the folder `EverydayAI\undo`.

## Security bulletins: does a new weakness concern this PC?

New weaknesses are published every day. `security_bulletins` turns the ones that concern this PC into checks, in minutes and without new program code.

1. Press **Check the bulletins now** on the card, or under **Show details** when it is green (or run `python -m bulletins`). Shield downloads the public lists and compares them with this PC.
2. What concerns you is on the card at once: what is wrong, which version has the fix, and the link. Weaknesses used in attacks come first. Shield compared the versions, so it does not ask first.
3. Update what the card names. It clears by itself at the next scan. If one is wrong for this PC, press **Leave one out...** and type a reason.
4. From then on every scan looks for it, until the fix is installed. Then the card is a PASS again.

| Source | What is compared |
|---|---|
| Microsoft's monthly releases | The Windows build, Microsoft Edge and Visual Studio Code, with the build that holds the fix |
| CISA, weaknesses used in attacks | The installed programs, by name and maker; the version comes from the CVE record |
| OSV | The Python packages of the Python that runs Shield, and npm packages (installed for all projects, and in the lock files of your MCP projects) |
| You | Anything you read in the news or in a forum, see below |

**A check of your own**, within a minute of reading about it:

    python -m bulletins add --program "7-Zip" --below 26.01 --title "Opening an archive can run code" --link https://...
    python -m bulletins add --npm some-package --version 2.4.1 --title "Malicious release" --urgent
    python -m bulletins add --file "%APPDATA%\example\*.js" --title "Left by a stealer" --urgent
    python -m bulletins add --port 11434 --title "Should be closed"
    python -m bulletins add --setting "HKLM\SYSTEM\CurrentControlSet\Services\Example|Start" --good 4 --title "The bulletin says: switch this service off"

It is on at once. `python -m bulletins list` shows all of them.

- **A scan stays light:** it uses no network and no AI, and reads only the parts of this PC that a switched-on check needs. Only the button downloads: about 100 MB the first time, 300 MB with npm packages, later only what has changed.
- **By itself, when you want that:** set `"look_every_days": 1` for `security_bulletins`, and Shield looks once a day in the background, at low priority (up to about 100 MB, less when a list has not changed). It is off until you switch it on. When the PC is offline nothing changes and it tries again after six hours; a source that does not answer is a note, and a WARN after a week.
- **Nothing about this PC is sent.** Whole lists are downloaded and compared here. For a program whose name is on the CISA list, its CVE number is asked for.
- **FAIL** when the weakness is used in attacks or the package is malicious, **WARN** for the others, when a source could not be read, and when the last look is older than `remind_days` (30; 0 switches the reminder off).
- **Python packages come with the whole command.** The card names the installed packages that do not accept the new version yet (they are updated in the same step), what to try after a big step, and the command that brings the old versions back. Shield only shows the commands, you run them.
- **No fix yet:** a weakness without a fix in a package that Shield itself needs does not keep the card yellow, because there is nothing you can do. The details name it, and after a week Shield asks you to look for a fix. One that is used in attacks is always a FAIL.
- **Not decided is said, not hidden:** an entry without a version that can be compared is listed under "look at this yourself". Once you know the answer, write it down as one `[[answer]]` block in `bulletins/products.toml`: the fixed versions, or that Windows does not have it. The card lists these under "known answers".
- Files: `%USERPROFILE%\EverydayAI\bulletins` (`rules.json`, `last_look.json`, `cache`). To start again, move that folder away.
- Revert: set `"enabled": false` for `security_bulletins`.

## PC settings: is the ground under the AI tools firm?

`pc_settings` compares a few Windows settings that decide how much a stolen sign-in or a lost laptop can cost: disk encryption, Secure Boot, memory integrity, protection of the sign-in process, the administrator question (UAC), Remote Desktop, sign-in without a password, and old protocols.

- **WARN** when a setting is not as it should be, with what to do. If you want it that way, press **Acknowledge**: it is quiet until the value changes. **PASS** when nothing is wrong.
- A setting Windows does not show is listed as "not known", never as fine.
- **Read-only**, without administrator rights and without starting a program. Shield changes none of these settings.
- **Another setting** is one block in `pc_settings.toml`; the same kind works for one PC with `python -m bulletins add --setting`.
- Revert: set `"enabled": false` for `pc_settings`.

## MCP tools: did a server change them after you approved it?

An MCP server tells your AI which tools it has, and the AI follows these descriptions. You approve a server once, but it can change the descriptions later, under the same name and version.

1. Press **Ask the servers** on the `mcp_tool_changes` card, or under **Show details** when it is green, and say Yes for each server you want asked. Shield starts it the way your AI tool does, asks for its list of tools, and ends it. No tool is used.
2. Press **Check and accept** and read the first list. Accept it.
3. Ask again whenever you like. What changed is shown with the new and the old text, one tool at a time.

- **FAIL** when a new or changed text asks for something a description has no reason to ask: ignore other instructions, keep something from you, read a file with keys, or hidden characters. **WARN** for any other change, a first list that waits, a server whose program was changed in the settings, and a server that gave no list. **PASS** when every list is as you accepted it. **SKIP** before the first question.
- **Which servers:** Claude Desktop (settings file and extensions), Claude Code, Cursor, and the projects in `mcp_project_roots`. An extension is asked with the default values of its options, and with an optional one left empty: your own values are not read. A server that Shield can never ask (it is on the internet, or needs a value without a default) is listed as such.
- **A scan starts nothing.** It reads one local file: `%USERPROFILE%\EverydayAI\mcp_tools\tools.json`.
- **Each yes is written to the approvals log** before the server is started. Keys from the settings are handed to the server, as your AI tool does; they are never shown or stored.
- By command: `python -m mcp_tools` lists the servers and starts nothing; `python -m mcp_tools ask "Claude Desktop: name"` asks one.
- Revert: set `"enabled": false` for `mcp_tool_changes`.

## Blocking AI services you do not use

An AI service that you installed and do not use can still start with Windows, open a port and go online. Shield can cut it off from the network with Windows Firewall rules. It can also stop AI web sites from opening in Chrome and Edge. **Ollama is chosen by default.** The others are off until you choose them.

1. Open the **Configure** tab and find `ai_service_block`. It lists the services on this PC.
2. Press **Apply** (or tick **Block** for another service). Shield shows every rule first.
3. Say Yes, then give administrator rights when Windows asks. The line changes to "Blocked".

- **What it blocks:** incoming connections on the service's port, and both directions for each of its programs, on every network. While it is blocked, the program cannot update itself or download anything.
- **Web sites:** ChatGPT (`chatgpt.com`, `chat.openai.com`) and Gemini (`gemini.google.com`) can be blocked in Chrome and Edge, for every user of this PC. Shield uses the browsers' own setting for blocked sites (`URLBlocklist`), so no particular antivirus is needed. While a site is blocked, the browser says that it is managed by your organization. A page that is already open may stay open until you reload it.
- **Nothing changes before you say Yes.** Your yes is written to the approvals log. Only rules named `EverydayAI-Shield block: ...`, and entries with a number from 770000 to 779999 in the browsers' lists, are ever added or removed.
- **To undo:** untick **Block** and say Yes. By hand: Windows Defender Firewall with Advanced Security, delete the rules with that name.
- **WARN** when a rule is missing, switched off or changed, when an update moved the program, when a blocked service is running, or when Windows Firewall is not in use. **PASS** when everything you chose is blocked or not installed. **SKIP** when you chose nothing.
- **Services:** Ollama, LM Studio, Jan, GPT4All, ChatGPT (desktop app and web site) and Gemini (web site). The list is data (`ai_services.toml`); copy a block to add your own.
- If you use Ollama: untick **Block** for it, or set `"block": []` in `config.json`.

## Security baseline: is something actually protecting this PC?

`security_baseline` asks Windows, read-only, who is protecting this PC and whether the basics are on. It does not care which antivirus you run, so it keeps working when a product is installed, replaced or removed.

- **FAIL** when no antivirus is actively protecting: Defender is not the active engine (passive mode, or real-time protection off) and no other registered product reports real-time protection on. This is the check that tells you Defender did not take over after a third-party suite (for example a trial of another suite) was uninstalled.
- **WARN** when protection is on but: Defender is the active engine and Tamper Protection is off; Defender is the active engine and its signatures are older than `max_signature_age_days`; another product reports itself out of date, snoozed or expired (a hint from Windows Security Center); or a Windows Firewall profile is off and no other firewall is registered as on.
- **PASS** names who protects, for example `ExampleAV (real-time on); Microsoft Defender sxs passive mode; Windows Firewall on in all profiles`.
- How: one hidden PowerShell call with a fixed script (`Get-MpComputerStatus`, `Get-NetFirewallProfile`, and the Security Center `AntiVirusProduct` / `FirewallProduct` classes). It only reads, prints JSON and sends nothing anywhere; a test fails if the script ever contains a changing verb. The Security Center `productState` number is decoded as a hint only (community-documented, not an official contract); Defender's own cmdlet is authoritative for Defender.
- Cost: one PowerShell start per refresh, the answer is kept in memory for `max_cache_age_seconds` (default 900). Not measured inside the running Shield.
- Revert: set `"enabled": false` for `security_baseline` in `config.json`. Settings: `severity`, `max_signature_age_days` (3), `max_cache_age_seconds` (900), `query_timeout_seconds` (60).

## Binary signatures: are the programs AI tools run the genuine ones?

`ai_binary_signatures` checks the programs themselves, not what they do: is `node.exe`, `python.exe`, `git.exe`, the shells, `ollama.exe`, the assistants' own `claude.exe` still the signed, unchanged program it was? A replaced interpreter is the supply-chain case an AI tool would run without noticing.

- **Which programs:** the names in `watch` found on PATH and in `extra_dirs`, every program in the approved baseline that still exists (so the PATH of the process that runs the scan, a window or a service, never makes an approved program look removed), plus up to `max_log_paths` existing `.exe` paths that an assistant's own commands named in the newest AI Activity day files (the log stores shell command lines, not the path of each program, so only paths written out in a command can be found; a bare `node` is covered by the watch list instead).
- **How:** Windows itself (`Get-AuthenticodeSignature`, `Get-FileHash`, one hidden PowerShell call for the files whose size or modification time changed). Paths travel to PowerShell in an environment variable, never inside the command text. Nothing is sent anywhere: no VirusTotal, no hash lookup. Windows may contact the certificate authority to check revocation when it verifies a signature, as for any signed program; that is the operating system's behaviour.
- **FAIL:** the signature no longer matches the file (changed after signing); a watched program whose signature is not trusted; a watched program that differs from the approved baseline in a way an update does not explain (the signer changed, or the content changed while the version did not).
- **WARN:** a watched program is unsigned or could not be verified; no baseline approved yet; a program in the baseline is gone, or changed with a new version (re-approve after you checked it was your update); a program an assistant's command named is not trusted. Unsigned programs named only in the log (your own tools) are counted, not warned about. A file inside a Microsoft Store app folder (`WindowsApps`) is not signed one by one, so an unsigned one is a note, not a warning; a broken signature there still fails.
- **Baseline:** `baseline\binary_baseline.json` (git-ignored, like the MCP baseline), written only by `python approve_binary_baseline.py` (`--dry-run` shows, `--yes` skips the prompt). It records only programs Windows reports as validly signed. A scan never writes it.
- Cost: the first scan reads every program once (hashing large executables takes a moment); later scans reread only a file that changed, or after `max_cache_age_seconds` (default 6 hours). Not measured inside the running Shield.
- A PASS means "signed by a trusted publisher and unchanged since you approved it".
- Revert: set `"enabled": false` for `ai_binary_signatures` in `config.json`. Settings: `severity`, `watch`, `extra_dirs`, `use_activity_log`, `activity_dir`, `max_files`, `max_log_paths`, `max_programs`, `max_cache_age_seconds`, `query_timeout_seconds`; optional top-level `binary_baseline_path`.

## Download gates: are the protections against bad downloads switched on?

`download_gates` asks Windows, read-only, whether the protections that actually stop a bad download or email attachment are on. It scans no files and changes no setting; it names the gate that is open and the command you would run yourself. Design and the research behind it (how Defender, Sophos, Norton and others do it, what a user-mode tool can and cannot do): `docs/DOWNLOAD_PROTECTION_DESIGN.md`.

- **Windows gates, whatever antivirus you run:** the Attachment Manager policy "Do not preserve zone information in file attachments" (`SaveZoneInformation = 1`) stops Windows tagging attachments with their origin, and SmartScreen, Office and antivirus products rely on that tag (`[!]`); SmartScreen app reputation switched off (`[~]`).
- **Defender gates, only while Defender is the active engine:** cloud protection off, sample submission set to "always prompt" or "never send" (block at first sight does not work then), block at first sight off, scanning of downloaded files and attachments off, behaviour monitoring or script scanning off. While another antivirus is active (Defender passive) these are listed as "not enforced now" with what would apply when Defender takes over; they do not raise a warning.
- **ASR rules:** email executables, downloaded scripts, unproven executables, obfuscated scripts and Office-created executables. Listed as notes (how many are in Block or Warn mode). Set `require_asr` to `true` to warn on the ones that are off or in audit mode. ASR works only with Defender as the antivirus.
- **How:** one hidden PowerShell call (`Get-MpComputerStatus`, `Get-MpPreference`, four registry reads); the command text is fixed and nothing from the PC goes into it. Nothing is sent anywhere. Kept in memory for `max_cache_age_seconds` (default 900).
- Not a blocker: this audits the gates; it does not scan or stop a file. A later phase (design, section 7) adds a read-only look at newly landed files.
- Revert: set `"enabled": false` for `download_gates` in `config.json`. Settings: `severity`, `require_asr`, `asr_rules`, `max_cache_age_seconds`, `query_timeout_seconds`.

## Download guard: what landed in your download folders (off by default)

`download_guard` is the second layer next to `download_gates`. The gates check that Windows and your antivirus are set to block bad downloads; the guard looks at the files that actually arrived and says which ones look wrong. It never blocks, moves, deletes or uploads anything (your antivirus works before the file lands; the guard works after). Design and the research behind it: `docs/DOWNLOAD_PROTECTION_DESIGN.md`; code and extension points: `download_guard/README.md`.

- **Turn it on yourself:** set `"enabled": true` for `download_guard` in `config.local.json` (or in the check's settings). With `folders` empty it watches the Downloads folder of the current user; list more (for example the Outlook attachment cache) in `folders`.
- **What it reads:** only the folders you name (depth 1, at most 200 files, files up to 14 days old, files still being written are skipped for 10 seconds). Per file: the web mark Windows or the browser wrote (`Zone.Identifier`), the real type from the first bytes against the name, double and right-to-left-override extensions, disk images (`.iso .img .vhd`), macro Office files, shortcuts and scripts, and a SHA-256 hash (size-capped per file and per scan). For programs that came from the web it asks Windows for the Authenticode signature (one hidden PowerShell call, paths passed in an environment variable, never in the command text).
- **Rules:** in `download_guard/policy.toml` (data, not code): ids T01-T10 (type), S01-S03 (signature), D01-D02 (disk-image and hash-list), E01-E06 (scan engines). A program from the web with no signature is MEDIUM (WARN); a broken signature or a program disguised by its name is HIGH, a disk image from the web is MEDIUM (FAIL, severity from the check setting). Edit or override a rule's severity under `policy` in the check settings; a bad file never stops a scan.
- **Local hash lists:** `bad_hashes_file` (known bad, HIGH) and `allow_hashes_file` (known good, suppresses findings for that hash), one SHA-256 per line. Nothing is looked up online.
- **eShield On-Demand:** each new web-marked program, archive or script is also scanned once with the Microsoft Defender command-line scanner (detection only: nothing is removed, quarantined or sent anywhere by Shield). Rules E01 (threat found, HIGH) and E02 (could not scan, LOW). `on_demand_scan` is `auto` (only while Defender is the active antivirus, so not while another antivirus is primary), `always` (also in passive mode; for testing) or `off`; per poll it is bounded by `on_demand_max_scans` (5), `on_demand_timeout_seconds` (60 per file), `on_demand_total_seconds` (150) and `on_demand_max_file_mb` (256). The switch **Defender scan of downloads (eShield On-Demand)** is in the tray menu and, in the Configure tab, inside the `download_guard` row: one setting in two places. It says "paused" while another antivirus is active (Shield reads that from the `download_gates` check, so it is known only while that check is on). In the tray (on = the guard is enabled and the scan is not `off`; unticking sets only `on_demand_scan` to `off`) and **Restart EverydayAI-Shield** (starts a helper that waits for this copy to end, then starts a new one; it writes `logs/restart.log`).
- **ClamAV and YARA (off by default):** two more engines that start a program you installed yourself (Shield installs nothing): ClamAV (`clamav_scan`, `clamav_path`; a threat is rule E03, HIGH; an old signature database makes the scan fail, never pass) and YARA (`yara_scan`, `yara_path`, `yara_rules_file`; a rule match is E05, MEDIUM; rules in source form only). Same per-poll budgets, detection only, programs found only from the configured full path (ClamAV also from the Program Files folder), never from `PATH`. A setting that is on but whose program or rules file is missing shows as a WARN problem. Details and settings: `download_guard/README.md`.
- **Result history:** `logs/download_guard.jsonl` (git-ignored), newest findings only, size-rotated (5 MB x 5 backups); no file contents and no URL query strings or credentials are stored.
- **Not a blocker:** a file that is already on disk was allowed in; run your antivirus on anything flagged. Quarantine is optional and off: with `quarantine` set to `on` in `config.local.json` a flagged file in a watched folder is moved (never deleted) to `logs/quarantine` and the check shows the command that puts it back; see the two bullets below.
- **Sysmon source (off by default):** `sysmon_source` = `auto` adds Sysmon event 15 to the folder polling, so a flagged file also names the program that wrote its web mark ("written by ..."). It needs Sysmon installed with the `FileCreateStreamHash` rule from `sysmon\sysmon-config-v3.xml` in EverydayAI-Handler (you apply that file yourself) and an account that may read the Sysmon log (a normal, not elevated, account is refused by Windows by default); if not, the check shows one WARN line and keeps polling the folders. Settings: `sysmon_max_events` (200 per poll), `sysmon_lookback_minutes` (60, first poll only), `sysmon_timeout_seconds` (20).
- **Quarantine (off by default):** `quarantine` (`off` or `on`), `quarantine_dir` (default `logs/quarantine`, git-ignored), `quarantine_min_severity` (`HIGH`, or `MEDIUM`; `MEDIUM` is broad: it includes every program, script, shortcut and disk image downloaded from the web, wanted or not), `quarantine_max_per_hour` (20). It only moves a file that is inside a watched folder, is a plain file, and has not changed since it was looked at (folder junctions are followed first, so one placed in Downloads cannot make Shield move a file from elsewhere); the moved file gets a `.quarantine` ending (so it cannot be started by a double click) and a `.json` note beside it. Restore with the `Move-Item ...` line shown under the finding (it needs no Shield), or with `download_guard.restore()`. Nothing is deleted or overwritten.
- Revert: set `"enabled": false`. Settings: `folders`, `depth`, `max_files`, `max_age_days`, `settle_seconds`, `max_hash_mb_per_scan`, `max_hash_file_mb`, `check_signatures`, `alert_hours`, `store_*`, `bad_hashes_file`, `allow_hashes_file`, `policy`.
- Packaging: the rules file is read at start; a compiled build must include it (`--add-data "download_guard/policy.toml;download_guard"`).

## Python libraries: did a dependency change or get a known vulnerability? (off by default)

`python_packages` watches the Python libraries Shield itself relies on (the names in `requirements.txt` plus `extra_packages`, at most 100) in the interpreter that runs Shield. It is the early-warning half of dependency hygiene: Dependabot and the weekly CI run watch the repository, this check watches the libraries actually installed on this PC.

- **Turn it on yourself:** set `"enabled": true` for `python_packages` in `config.local.json` (or in the check's settings). The first scan only records the installed versions (no warning).
- **What it reports:** `WARN` when a watched library was upgraded, downgraded, installed or removed since the last scan, or is older than the minimum `requirements.txt` asks for. A downgrade or removal says "look closer" (updates normally go up). Press **Acknowledge** on the card to accept the change and return to `PASS`. Every change is also written to the log, one line each.
- **Optional advisory audit (`"audit": "auto"`; default `"off"`):** runs `pip-audit` (you install it yourself; Shield installs nothing) against the installed libraries at most every `audit_interval_hours` (default 24). `pip-audit` sends library names and versions to pypi.org, so it is off by default. A vulnerability in a watched library is `FAIL` until you upgrade the library or list the ID in `pip-audit-ignore.txt` (same file and rules as CI: ID, review-by date, reason). The program is found only from `pip_audit_path` or `<Python>\Scripts\pip-audit.exe`, never from PATH.
- **State:** `history\python_packages_state.json` (local, git-ignored): versions seen, waiting changes, acknowledgements, last audit. A corrupt file is renamed `.bad-<time>` and a fresh one started.
- Revert: set `"enabled": false`. To start over, delete the state file.
- Settings (config.json, `python_packages`): `requirements_file`, `extra_packages`, `state_file`, `audit`, `pip_audit_path`, `ignore_file`, `audit_interval_hours`, `audit_timeout_seconds`.

## Ollama exposure: expected status loopback only

**Expected state:** `netstat -ano | findstr 11434` shows only `127.0.0.1:11434`
(or `[::1]:11434`). The Ollama API has no authentication, so any other binding lets
anyone who can reach the port list, pull, delete and run models.

FAIL on: `0.0.0.0` (IPv4 wildcard), `[::]` (IPv6 wildcard), a LAN/public IP, or
`OLLAMA_HOST` set to a non-loopback value in the process, **user or machine**
environment (flagged before it takes effect on the next Ollama restart). A custom
port in `OLLAMA_HOST` is checked too.

---

## Running one copy, and no console windows

Only one Shield can run at a time (the dashboard and `everydayai-shield_service.py` in standalone mode share the guard). A second start exits with a message instead of running a second set of checks and scans. The guard is a named Windows mutex (`single_instance.py`), which Windows releases by itself if the Shield crashes. Every child process (`netstat`, `tasklist`, PowerShell, Nmap) is started through `process_utils.run_hidden()` / `popen_hidden()` so that no console window opens when the Shield runs under `pythonw.exe`. `tests/test_no_raw_subprocess.py` fails if a new check calls `subprocess` directly.

## Nmap health: scans this PC and reports a verdict

`check_nmap_health` shows the verdict of `nmap_health.py`, which runs [Nmap](https://nmap.org) against **this PC only** (127.0.0.1 and this PC's own LAN addresses) with TCP connect scans, so no admin rights are needed. Nmap is an external program the script runs as a command, the way other checks call `netstat`; it is not a Python package and not a connector, and it must be installed separately.

The engine loops every minute and a scan takes minutes, so the check never scans inline: it reads the latest result from the log folder and, when that result is older than `min_interval_hours` (default 24), starts one detached background scan and reports the previous result meanwhile. Run it by hand with `python nmap_health.py --mode quick|full --log-dir <folder>`.

| Verdict | Meaning |
|---------|---------|
| `FAIL` | A script reported VULNERABLE (e.g. Heartbleed), SSLv2/v3 is on, or a vulners CVE with CVSS 7.0 or higher matched |
| `WARN` | TLS 1.0/1.1 or 3DES enabled, certificate expiring within 30 days, a LIKELY VULNERABLE heuristic, lower-CVSS CVE matches, a port that is new compared with the approved baseline, or no approved baseline yet |
| `INCONCLUSIVE` | A required check errored or did not run, so the result cannot be called a pass. The Shield card shows it as WARN |
| `PASS` | All required checks ran and found nothing |

**Modes.** `quick` (about 2 minutes) discovers every TCP port on 127.0.0.1 and on each LAN address (so ports that listen only on the LAN address are found), then runs service detection plus the Heartbleed and SSL checks. `full` adds the vulners, vulscan and "vuln and safe" scripts and takes 10 minutes or more per run; it is the mode set in `config.json`, and because the scan runs in the background that does not block the Shield. Set `"mode": "quick"` to skip those scripts.

**Note on full mode.** The extra scripts find less than they sound like they would on a typical Windows PC:
- vulscan matches against local CVE files. Those files are only as new as the last update (the copy used here stops around 2017), so vulscan cannot flag recent CVEs.
- vulners needs service version strings. Windows RPC and SMB services do not report them, so it often returns nothing.
- Nmap cannot see operating system patch levels (for example a .NET Framework CVE). Check Windows Update history or use an authenticated scanner such as Greenbone or Nessus Essentials for that.
- A script that errors is listed as an advisory note and never counts as a clean result. Only the SSL/Heartbleed scripts are required.

**Baseline.** The first run is `WARN` ("No approved baseline yet") on purpose. After reviewing the open ports, approve them with `python nmap_health.py --approve-baseline --log-dir <folder>`. A port that is new after that is accepted on the card with a reason (**Check and accept...**), and the card clears without a new scan. Later runs flag any new port and any port that became reachable from the LAN. Ports 10000 and above are compared by owning process, not number, because IDEs and Windows services pick new ports each run.

**Limits that flag abnormal findings.** More than 40 open ports in total, or more than 4 local IPv4 addresses (only the first 4 are scanned), is a `WARN`. More than 100 ports to analyze in one run is `INCONCLUSIVE` because the surplus is skipped. A discovery result with an unexpected host count is a `WARN`. The limits are the constants `MAX_EXPECTED_OPEN_PORTS`, `MAX_PORTS_ANALYZED` and `MAX_LOCAL_IPS` in `nmap_health.py`.

**Logs** go to the `log_dir` in `config.json`: `runs_YYYY.csv` and `findings_YYYY.csv` (one pair per year, rolled to `_partN` past 5 MB), `latest.json`, `baseline.json` and `raw/` (the newest 10 raw Nmap XML archives). The folder is kept at 40 files or fewer by deleting the oldest raw archives.

**Example: a real catch (2026-12-12).** The first full scan returned `FAIL`. vulners matched the version that PyCharm's built-in web server reports (listening on 127.0.0.1 only) to CVE-2026-118697 (CVSS 9.0) and CVE-2026-118696 (CVSS 8.0), which belong to JetBrains' eMudhra certificate incident; JetBrains reported no known exploitation. PyCharm 2026.2.3 was below the fixed 2026.2.4. The fix was to update PyCharm. A rescan after updating to 2026.2.6 no longer listed those two CVEs and returned `WARN` for CVE-2026-123854 (CVSS 5.5, a Jupyter notebook issue fixed in 2026.3). After updating to 2026.3.1 the scan returned `PASS`.

**Limit shown by that example.** Version matching only sees a program while it is running and answering on a port. The `PASS` after the 2026.3.1 update was recorded with PyCharm closed, so it says nothing about PyCharm itself; that installed version was confirmed from the product's own `product-info.json`. Rescan with the program open to check it.

## About and help

Right-click the tray icon and choose **Help > About EverydayAI-Shield** (the Help submenu also has **Open README**), click **About (F1)** in the status bar, or press **F1**. The box shows the product, the version (`version.py`), the **source version** (the git commit and branch of the folder the program runs from, for example `2f72e20 (main)`), the author and where the help is (this README and `docs\`; the log is `logs\everydayai-shield.log`). **Copy details** copies the rows to the clipboard. The commit is read from the `.git` folder without starting git and shows the last commit, not edits you have not committed yet. A packaged build without a `.git` folder reads `build_info.json` next to the program (`{"commit": "<40 hex>", "branch": "main"}`), which the packaging step writes; with neither, the row says "not available".

## Accepted tools that run encoded PowerShell (`suspicious_processes`)

Many tools start PowerShell with `-EncodedCommand`. The check decodes each payload and judges the text: a download cradle, in-memory execution, a hidden window or a bypass is a FAIL. A web address alone is also suspicious (FAIL) unless the command comes from a tool you accepted. To accept one, add an entry to `checks.suspicious_processes.trusted_encoded_parents` in your **`config.local.json`** (not the tracked file): `{"parent": "python.exe -m windows_mcp", "starts_with": "<the first characters of that tool's decoded commands>"}`. Both must match: the parent text exactly (ignoring case) and the start of the decoded command. For such a command the only red flag allowed is a web address, and it then shows as a **WARN-RISK** with the full decoded text (up to 2000 characters); anything else in it stays a FAIL. A suspicious finding now names what matched, for example `[matched: https://...]`, because the preview shows only the first 90 characters.

## Allowed scheduled tasks (`suspicious_processes`)

`suspicious_processes` flags scheduled tasks whose command looks risky (encoded PowerShell, hidden windows, script hosts such as `wscript` or `mshta`, download commands). A task you created yourself can be allowed in `config.json` under `checks.suspicious_processes.allowed_tasks`:

```json
{ "name_prefix": "\\MyTask", "command_contains": "C:\\Scripts\\my_task.ps1" }
```

An entry matches only when **both** the task name starts with `name_prefix` **and** the command contains `command_contains`, so a lookalike task name with a different command is still flagged. If an entry no longer matches any task (the task was deleted or renamed), the check shows a `WARN` ("allowed scheduled-task entries no longer match any task") asking you to remove it. Restart the Shield after editing `config.json`.

**Better: sign it.** An entry in the settings knows a task only by its name and folder, so a script in that folder can be changed without a word. **Sign my tasks...** on the card shows each task with the scripts behind it (also a `.ps1` that is started by a `.vbs`) and signs their content with [your own signature](docs/OWN_SIGNATURE.md): one PIN for all. Signed tasks take one line on the card. When a script changes, or what the task starts, or as whom, the card turns yellow and names it. A task that is not in the settings can be signed as well. What is not covered: data files, modules that a script loads by name, and names that a script puts together while it runs.

Programs that start with Windows are counted by publisher when Windows confirms their signature. One without a valid signature, and one that only runs something else (`powershell.exe`, `rundll32.exe` and the like), is listed by itself.
---
## Quick Start

### 1. Install

```bat
setup.bat check
setup.bat
```

The first only looks: is this PC ready, and what would be in the way? The second looks as well, installs into Shield's own folder, puts a shortcut on the desktop and does a first scan.
No administrator rights are needed, and nothing is sent anywhere. What each message means, the report you can send when you need help, and how to take it away again: [docs/INSTALL.md](docs/INSTALL.md).

By hand: `pip install pystray Pillow pywin32`, then `python everydayai-shield.py`.

### 2. Run GUI Dashboard
Use the shortcut on the desktop, or `start_shield.bat`.
- Runs in system tray (shield icon: green=clean, yellow=warnings, orange=accepted risk, red=issues)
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

## Running Tests

```bash
pip install pytest
python tests/run.py            # all of them, several at once
python tests/run.py undo       # only one folder, or files with this in their name
```

`pytest` alone runs the same tests one after the other; that is what CI does (see the badge at the top). No administrator rights are needed, and a test never touches the network, your clipboard or your own files. [tests/README.md](tests/README.md) says which folder holds what, and the rules for a new test.

---

## Agentic Fix Loop with Claude Code

When tests fail, use Claude Code to run an autonomous fix-test-fix loop instead of manually copying files.

### Launch Fix Loop

```bat
cd <the folder of EverydayAI-Shield>
claude --max-turns 20
```

Use this prompt:

```
Run the test suite: python tests/run.py
Read the failures. Fix the files directly. Re-run tests.
Repeat until 0 failures. Do not ask me for permission on file edits
- just fix and re-run. Tell me when done.
```

### Skip Permission Prompts

Press Shift+Tab when first prompted for edit confirmation to allow all edits for the session.

Or launch with:

```bat
claude --max-turns 20 --dangerously-skip-permissions
```

### Claude Code Tips

- Default turn limit is 10. Use --max-turns 20 for multi-failure fix loops
- If it hits the limit mid-run, type continue to resume
- Use /btw to ask a side question without interrupting the current task
- Ctrl+B runs a command in the background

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

Run the dashboard and the scan from a **normal (non-admin) PowerShell**. No check needs administrator rights. `claude_code_permissions` looks at **Claude's own processes**: it FAILs when Claude itself runs as Administrator, because it can change system files then. When only Shield runs as Administrator, the card stays as it is and says so in a line.

| What | Run as | Notes |
|------|--------|-------|
| Dashboard / scan | Normal PowerShell | All checks run |
| Regular tests | Normal PowerShell | The one admin-only test is skipped with an informative message |
| Admin-only test | Admin (`run_tests_admin.bat` in the tests folder) | Run only to verify that test |
| Windows service install | Admin | One-time step (`python everydayai-shield_service.py install`) |

Severity in `claude_code_permissions`: Claude running as Administrator is an issue (FAIL); that Windows does not say is a warning. A wildcard shell/interpreter allow rule is a warning (WARN).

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

   If the check takes several seconds, add `RUN_LAST = True` to the file: it then runs after the quick ones.

   If a part of the PC could not be looked at (a file that cannot be read, an answer that is empty), call `could_not_look("what it was")` from `process_utils`. A `PASS` then becomes
   a `WARN` with "Not fully checked". `run_hidden` does this by itself for a command that gives no answer.

4. Approve the file: `python approve_check.py check_<yourname>.py`. It shows the file's facts and asks you in the terminal. A check is code that runs with your rights, so Shield
   loads only its own unchanged files (`checks/MANIFEST.sha256`) and files you approved. The approval is for exactly this content: after an edit, approve it again.
5. Click **↺ Reload All Checks** in the dashboard → **Configure** tab

A file that is not approved is not run. The Dashboard shows it: WARN for a new file, FAIL when one of Shield's own files was changed, WARN when one is gone.
`python approve_check.py` lists what is waiting, `--remove` takes an approval back. The Windows service reads the approvals of the account it runs as.
After a reviewed change to one of Shield's own checks, run `python check_trust.py write`; a test fails until the manifest is up to date.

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

### This PC's own settings: `config.local.json` (git-ignored)

`config.json` is committed, so it holds only generic values. A setting that belongs to this PC only (for example the folder EverydayAI-Handler writes
the AI Activity log to) goes in `config.local.json`, next to `config.json`. It is never committed (listed in `.gitignore`). Copy
`config.local.example.json`, keep only the keys you want to change, and set them:

```json
{ "checks": { "ai_activity_chain": { "activity_dir": "C:\\path\\to\\ai-activity" },
              "ai_sanity":         { "activity_dir": "C:\\path\\to\\ai-activity" } } }
```

* Loaded layer by layer by `config_layers.py` (used by `engine.load_config` / `save_config`, so the window, the service and `approve_mcp_baseline.py` all see the same merged settings). Dictionaries merge key by key; a number, text or list in the local file replaces the one in `config.json`; a key it does not mention keeps its `config.json` value.
* **Save & Apply never writes a local-owned value into `config.json`.** If you change such a value in the window, the new value is written to `config.local.json`. Every other setting is saved to `config.json` as before.
* A local file that cannot be read is ignored with a warning in the log and is left as it is (nothing personal was loaded, so nothing personal can reach `config.json`).
* Both files are written by writing a temporary file and swapping it in, so a crash cannot leave half a config.
* Adding another source later (a SQLite table, a managed policy file) is one more layer in `config_layers.py`; the callers do not change.

---

## Architecture

```
EverydayAI-Shield/
├── everydayai-shield.py              # GUI + system tray (main entry point)
├── everydayai-shield_service.py      # Windows service wrapper / headless runner
├── engine.py                # CheckResult model, CheckRegistry, ScanEngine, Logger
├── check_runner.py          # Runs one check inside a time limit
├── claude_settings.py       # Where Claude Code finds managed settings on Windows (files and policy registry values)
├── check_trust.py           # Which check files may run: Shield's own unchanged files and files you approved
├── approve_check.py         # Approve a check file you added or changed (asks you in the terminal)
├── finding.py               # A result's findings as data (kind, exact target, stable id)
├── approvals.py             # Local, hash-chained log of permissions the owner gave (python approvals.py lists it)
├── review.py                # Check and accept: which findings can be accepted, and writing the acceptance (no window code)
├── review_window.py         # The window for it: one finding per page, its text, a reason
├── last_state.py            # The results of the last scan, shown at the next start
├── products/                # Sign-And-Recognize: the file a product copies, and the permits you signed (docs/SIGN_AND_RECOGNIZE.md)
├── own_signature/           # Your own signature with Windows Hello: the key, the book of what you signed, and the check (docs/OWN_SIGNATURE.md)
├── bulletins/               # Security bulletins: downloading, comparing, and the checks that come out of it
├── app_log.py               # Shield's own log: size, age, --debug
├── self_use.py              # What Shield itself uses: processor, memory, handles, threads
├── house_rules.toml         # What an AI agent must never do
├── pc_settings.toml         # The Windows settings that pc_settings compares
├── undo/                    # Copies of project files: what changed since the starting point, and putting a file back
├── task_facts.py            # What a scheduled task starts: its command, as whom, and the scripts behind it
├── publishers.py            # Who signed a program, as Windows checks it
├── process_facts.py         # What Windows itself knows about a process: program, command line, folder, start
├── project_files.py         # Your project folders, and git asked in a way that only reads
├── mcp_tools/               # MCP tools: finding the servers, asking one for its list, and what you accepted
├── agent_text.py            # Hidden or odd text that is meant for an AI (instruction files, tool descriptions)
├── gui_gc.py                # Memory clean-up on the window's own thread only
├── gui_log.py               # Queue between the log and the Live Log tab (a log line never touches the window from another thread)
├── signed_approvals.py      # Your signature under the approvals an AI tool wrote down
├── to_sign.py               # Everything that waits for your signature, from every check, in one form (no window code)
├── sign_window.py           # The one window for it: tick, read, one PIN; and taking back
├── beside.py                # Work that takes a moment, done beside the window
├── evidence_tab.py          # The AI Evidence tab: check approvals, make the evidence report
├── evidence_view.py         # What that tab shows and how it starts the report (no window code)
├── recovery.py              # The recovery sheet: what to do when an AI login may be stolen (accounts and steps in recovery.toml)
├── gate/                    # Agent gate: judges an AI agent's tool call before it runs; watches and logs only (see gate/README.md)
├── ai_evidence/             # AI Evidence Report: what AI tools did in one project, from local records; runs on demand only (see ai_evidence/README.md)
├── config_layers.py         # config.json + git-ignored config.local.json, merged on load, split on save
├── version.py               # The one place the version number is written (MAJOR.MINOR.PATCH.BUILD); the status bar reads it
├── config.json              # All generic configuration (committed)
├── config.local.json        # This PC only (git-ignored; see config.local.example.json)
├── approve_mcp_baseline.py  # Explicitly writes the MCP baseline (never run by the scan)
├── approve_binary_baseline.py  # Explicitly writes the binary-signature baseline (never run by the scan)
├── requirements.txt
├── icon_img/                          # program icon, red shield with white E: EverydayAI-Shield.ico (window, shortcut, header, tray); spares: EverydayAI-Shield_ori.ico (earlier red, smaller), EverydayAI-Shield_purple.ico (half purple / half black design)
├── port_owner.py                      # Which program file is behind a process number, also for a service, without administrator rights
├── process_utils.py                   # run_hidden / popen_hidden: child processes without a console window
├── chat_permits.py                    # What you signed once for a chat of an AI tool: where it may delete, what it may stop, until when
├── command_targets.py                 # Which folder a command deletes from and which program it stops, read from its text
├── state_file.py                      # What the Shield remembers: written whole or not at all, a damaged file is kept
├── own_files.py                       # Is what the Shield remembers still as the Shield left it?
├── origins.py                         # Where a program without a signature comes from: what put it here, when, and was it ever opened
├── secret_shapes.py                   # What keys, passwords and card numbers look like: one list for the clipboard and the environment check
├── desktop_state.py                   # Is the PC locked, was something copied: asked without starting a program
├── windows_answer.py                  # One fixed, read-only question to Windows (PowerShell, JSON), asked again when the answer is old
├── npm_globals.py                     # The npm packages installed for all projects, read from their folders
├── npm_spec.py                        # Which package a command like npx fetches, and whether its version is fixed
├── ack_all.py                         # Acknowledge All: what it clears (WARN only) and how
├── config_view.py                     # Configure tab grouping by severity, the Show: filter, search, folded groups (pure logic, no window code)
├── full_speed.py                      # Asks Windows not to slow Shield down while its window is not visible
├── ai_proof.py                        # Which findings of the sanity check Shield can prove to be harmless by itself
├── accepted_risks.py                  # Reads your list of accepted risks
├── card_help.py, card_help.toml       # What each card means and what to do, shown under Show details
├── dashboard_view.py                  # Dashboard grouping by status, the Show: filter values, folded groups (pure logic, no window code)
├── gui_widgets.py                     # Rounded raised buttons, bordered status badges, tab bar, auto-hiding scrollbar
├── scroll_router.py                   # Mouse wheel and keys scroll the tab that is showing (one set of window-wide bindings)
├── about.py                           # Text of the About box (rows and the copy text), no window code
├── build_info.py                      # Source version: git commit and branch read from .git (or build_info.json), never starts git
├── gui_theme.py                       # Colours, sizes and fonts of the form (shared EverydayAI kit, UI_STYLE_VERSION inside)
├── gui_forms.py                       # Shared form helpers (fields, buttons, two-panel forms); same file as in EverydayAI-Handler
├── logchain.py                        # Hash chain over the AI Activity day files (shared with EverydayAI-Handler; identical copy)
├── ai_sanity/                         # Signature engine and signatures (shared with EverydayAI-Handler; identical copy, see its README.md)
├── restart.py                         # Tray "Restart EverydayAI-Shield": detached helper that waits for the old copy, then starts a new one
├── file_access.py                     # Which other accounts can read or change a file (permissions only, never the content); used by ai_login_files
├── ai_block.py                        # Cuts AI services off from the network with Windows Firewall rules (you choose them in the Configure tab)
├── ai_services.toml                   # The AI services ai_block.py knows: ports, programs, Store apps
├── elevate.py                         # Runs one Windows program with administrator rights, after Windows asked you
├── on_demand_setting.py               # Switch "Defender scan of downloads (eShield On-Demand)" for the tray and the Configure tab: the setting and its state in words
├── download_guard/                    # Download tripwire package: sources, enrichers, detectors, responders, store, policy.toml (stdlib only, see its README.md)
├── gui_style.py                       # Shared ttk styling (kit file); the look rules live in UI_Style_Guide.md
├── single_instance.py                 # one-copy-at-a-time guard (named mutex)
├── nmap_health.py                     # Nmap scan engine (verdict, baseline, CSV logs); used by check_nmap_health and runnable alone
├── setup.bat                          # Looks at this PC, installs, first scan; `setup.bat check` only looks (docs/INSTALL.md)
├── start_shield.bat                   # Starts Shield with the Python that setup.bat made for it
├── start_errors.py                    # An error before the window is there: a box and logs\start_error.log
├── connections.py                     # The answer of netstat, read by its form (also on a Windows in another language)
├── first_setup/                       # facts.py (looks), judge.py (what it means), install.py, first_scan.py, report.py
├── checks/
│   ├── check_mcp_package_integrity.py    # Supply chain patterns (hooks, typosquats, unpinned)
│   ├── check_mcp_baseline_drift.py       # Lookalike packages + dependency drift vs approved baseline
│   ├── check_env_secrets_exposure.py     # Credentials in wrong places
│   ├── check_ollama_exposure.py          # Ollama network binding
│   ├── check_mcp_injection_exposure.py   # High-privilege MCP servers ON (prompt-injection reach)
│   ├── check_claude_code_permissions.py  # Claude Code CLI config audit
│   ├── check_ai_login_files.py           # Can other accounts open the files where AI tools keep their sign-in (permissions only)
│   ├── check_ai_service_block.py         # Are the AI services you do not use really cut off from the network (Windows Firewall)
│   ├── check_agent_instructions.py       # Hidden text and harmful lines in the files that AI agents obey
│   ├── check_house_rules.py              # Did an AI agent break one of your standing rules
│   ├── check_pc_settings.py              # Disk encryption, Secure Boot, UAC and other Windows settings
│   ├── check_windows_accounts.py         # A new account, administrator or Remote Desktop user
│   ├── check_own_signature.py            # Is everything you signed still what you signed?
│   ├── check_own_files.py                # Did something else write in the files where Shield keeps what you decided?
│   ├── check_tool_gate.py                # The gate in front of an MCP server: in place, gone around, and what it saw
│   ├── check_command_approvals.py        # Commands of AI tools that needed your approval and have none
│   ├── check_product_notes.py            # Which products of yours sign what they do
│   ├── check_project_undo.py             # What changed since your starting point, and putting a file back
│   ├── check_project_safety.py           # Vanished files, a lost git history, and work that is only on this PC
│   ├── check_localhost_port_scan.py      # Unexpected local services
│   ├── check_nmap_health.py              # Verdict of the Nmap scan of this PC (reads the latest result)
│   ├── check_network_beaconing.py        # AI process outbound connections
│   ├── check_suspicious_processes.py     # Persistence mechanisms
│   ├── check_browser_extension_audit.py  # Chrome/Edge extension risks
│   ├── check_ai_activity_chain.py        # AI Activity log edited, cut or added to by hand (hash chain)
│   ├── check_ai_sanity.py                # Signatures over the AI Activity log (tunnels, piped installers, MCP config changes ...)
│   ├── check_security_baseline.py        # Is an antivirus actively on, Defender tamper/signatures, firewall profiles (read-only)
│   ├── check_ai_binary_signatures.py     # Authenticode signature + baseline of the programs AI tools run (read-only, nothing sent out)
│   ├── check_download_gates.py           # Are SmartScreen, Mark of the Web, Defender cloud/download scanning and ASR rules on (read-only)
│   ├── check_download_guard.py           # What landed in the download folders: web mark, type vs name, risky types, signature (read-only, off by default)
│   ├── check_python_packages.py          # Installed Python libraries: changes, below-minimum, optional pip-audit (alert only, off by default)
│   └── check_clipboard_exfil.py         # Credential in clipboard warning
└── logs/
    └── everydayai-shield.log                      # Shield's own log, a new file every day
```

---

## Antivirus + EverydayAI-Shield: Division of Labour

| Threat | Antivirus | EverydayAI-Shield |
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
| Antivirus or firewall switched off, or Defender not taking over after a suite is removed | ✅ (its own console) | ✅ (`security_baseline`, vendor-neutral) |

---

## Log Location

`EverydayAI-Shield/logs/everydayai-shield.log`: a new file every day, and when a file reaches 5 MB. Older files are kept for 30 days (`log_retention_days`), at most 50 MB together.
It holds the start (version, source, process, administrator or not), what Shield itself uses 5 seconds later, every setting that was changed (old -> new), and a check only when it says something else than before.
`python everydayai-shield.py --debug 10` writes every step, and every 10 minutes what Shield uses to `logs/shield_use_<day>.csv`. Use it to find a leak, not every day.
Open from dashboard: **Live Log** tab → **Open Log File**.

---

## Requirements

- Windows 10/11
- Python 3.11+
- Optional: `pystray` + `Pillow` for tray icon
- Optional: `pywin32` for Windows service mode
- Nmap, installed separately (for `nmap_health`; without it that check reports INCONCLUSIVE)
