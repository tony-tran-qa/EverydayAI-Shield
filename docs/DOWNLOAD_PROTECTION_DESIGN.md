# Download and email-attachment protection: feasibility and design

Status: 2026-12-23. Phase 1 (`check_download_gates`) is built and on. Phase 2 (`download_guard` package and `check_download_guard`, alert only) is built and off by default. Phase 4a (eShield On-Demand: the Defender command-line scanner as an optional engine, detection only) is built, runs only while Defender is the active antivirus, and is switched from the tray; whether Defender scans on demand while another antivirus is primary is still unverified. Phases 3, 4b (ClamAV, YARA) and 5 are design only.

Context (2026-12-23): the third-party antivirus on this PC expires soon, so Microsoft Defender becomes the active engine. Shield and the guard supplement Defender: `download_gates` then enforces the Defender gates (cloud protection, block at first sight, scan downloads), and the Phase 4 Defender on-demand detector moves up in priority because it needs no new program.

## 1. The question

Can EverydayAI-Shield intercept malware that arrives as a web download or an email attachment?

**Answer.** Blocking a file *before* it reaches the disk needs a kernel driver (a file-system minifilter or Windows Filtering Platform callout) or a TLS-intercepting local proxy. Commercial products do this. A Python user-mode tool should not: a driver needs a signing programme and can blue-screen the PC, and a TLS proxy weakens every HTTPS connection on it. What Shield *can* do safely is the layer every route shares, the moment a file lands on disk, plus an audit that the Windows protections which do the blocking are switched on. Web, webmail, Outlook, chat and USB all end as a file on NTFS, so one file-level design covers all of them.

## 2. How the products do it

| Product / mechanism | Web downloads | Email attachments | Source |
|---|---|---|---|
| Windows (built in) | Browsers and mail clients write a Mark of the Web, an NTFS stream `Zone.Identifier`; SmartScreen reputation is checked for it even for Chrome and Firefox downloads | Outlook tags attachments that are opened or saved with Save As; the tag is missing when the attachment is dragged out (tested on Outlook 2010, current behaviour not verified) | Microsoft KB 883260; textslashplain 2016, 2023 |
| Microsoft Defender Antivirus | Real-time scan, cloud lookup ("block at first sight" applies to executables that come from the Internet zone), AMSI for scripts | Same file-level path; attack surface reduction rule "Block executable content from email client and webmail" | Microsoft Learn |
| Attack surface reduction (ASR) | Rule "Block executable files from running unless they meet a prevalence, age, or trusted list criterion" | Rule "Block executable content from email client and webmail"; JS/VBS launching downloaded executables is a third rule | Microsoft Learn rules reference |
| Sophos | Kernel driver `Sntp.sys` registers Windows Filtering Platform callouts to intercept network flows; optional HTTPS decryption; a browser extension for policy | n/a in the sources read | Sophos blog, Sophos docs |
| Norton | n/a | Monitors the mail ports (POP3, IMAP4, SMTP), intercepts the transmission, scans, then passes the message on | Norton support |
| Kaspersky (for comparison) | n/a | Protocol scanning, plus an Outlook extension because protocol level cannot see Exchange | Kaspersky docs |
| Trellix and consumer web-advisor extensions | Browser extension rates links and blocks malicious navigation and suspicious downloads (Trellix Web Control); a separate background service running with system rights scans downloads (second point from a forum post, not vendor text) | on-access scan on the file | Trellix, vendor extension page, forum thread |

The pattern: a **sensor** (driver, WFP callout, extension, mail hook) feeds a **verdict engine** (signatures, heuristics, cloud reputation) and a **throttle** (block, quarantine, prompt). Ours cannot have a kernel sensor, so ours is a user-mode sensor with detection and a deliberately conservative response.

Two limits worth knowing before copying them:
- ASR works only with Defender as the antivirus: "You can't configure attack surface reduction to use another security solution." While another product is the active antivirus these rules do nothing; they become relevant when Defender takes over after the other antivirus is removed.
- Local TLS interception has a bad record (Carné de Carnavalet and Mannan, NDSS 2017, "Killed by Proxy"). Not an option here.

## 3. What Shield can do (layers, safest first)

**L0. Audit the gates (read-only, Phase 1).** One check asks Windows, read-only, whether the blocking features are on: SmartScreen policy, Defender cloud protection and sample-submission level (block at first sight), "scan all downloaded files and attachments", each ASR rule from section 2 and its mode (off, audit, warn, block), Attachment Manager policy. Output: PASS/WARN with the exact setting and how to change it. This is the highest value for the least risk and it lines up with `security_baseline` (same collector pattern, same Windows quirks).

**L1. Landing tripwire (read-only, Phase 2).** A bounded, local scan of newly created files in the places downloads and attachments land: the browser download folders, `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`, `%TEMP%`, the desktop. For each new or changed file, from local data only:
1. Mark of the Web: read the `Zone.Identifier` stream (ZoneId, HostUrl, ReferrerUrl). No tag on a file in a download folder is itself a finding (containers and drag-and-drop lose the tag; attackers delete it).
2. Type triage: extension against the real content (magic bytes), double extensions, risky types for a home user (`.lnk .iso .img .vhd .hta .chm .js .vbs .wsf .ps1 .bat .cmd .scr .one`, macro-enabled Office), containers that hide files from the tag (MITRE T1553.005 recommends treating container formats specially), HTML files that build a download in the page (HTML smuggling).
3. Signature and hash: SHA-256; Authenticode status (shared with `ai_binary_signatures`); match against a local hash list.
4. Optional engines behind one interface (section 4): Microsoft Defender on-demand scan of the file, ClamAV (`clamscan.exe` as a separate process), YARA rules.
Result: a finding per file keyed by hash, never file contents. Nothing is uploaded; there is no VirusTotal lookup.

**L2. Event source (Phase 3, needs your approval).** Sysmon event 15 (FileCreateStreamHash) records the program that wrote the stream and, from Sysmon 11.10, the stream text (the download URL) when it is under 1 KB. That gives "which program downloaded this file from where" at the moment it happens, instead of polling. Gap found: `sysmon-config.xml` and `sysmon-config-v2.xml` in the Handler folder have no `FileCreateStreamHash` rule, so they would not record it. Adding an include rule for `Zone.Identifier` is a one-line change, but it is a change to something you will apply yourself, so it is listed as a question.

**L3. Response (opt-in, default off).** Alert only by default. A quarantine option moves a flagged file into a Shield-owned folder (never deletes, logs every move, restore command shown). It changes files on the PC, so it stays off until you turn it on in `config.local.json`.

**Not planned:** kernel driver, WFP callout, local TLS proxy, mail-port proxy (modern mail uses TLS and Exchange, so a port proxy sees nothing without interception, which is why Kaspersky needs an Outlook extension).

## 4. Object design (modular, so SQLite or an installer can be added later)

Package `download_guard/`, stdlib only, no import of Tk, config or checks, like `ai_sanity/`.

```
download_guard/
  model.py        FileEvent, Finding, Verdict (dataclasses; versioned record contract)
  sources.py      Source protocol -> FolderSource (polling, size+mtime cache, bounded N files), SysmonSource and CompositeSource (built 2026-12-23)
  enrich.py       Enricher protocol -> MotwReader, TypeSniffer, HashEnricher, SignatureEnricher
  detectors.py    Detector protocol -> TypeTriage, LocalHashList, DefenderOnDemand, ClamAV, Yara (optional ones load only if installed)
  policy.py       turns detector results into severity; data file, not code
  responders.py   Responder protocol -> AlertOnly (default), Quarantine (opt-in)
  store.py        Store protocol -> JsonlStore now; SqliteStore later without touching the rest
  signatures/     TOML data (like ai_sanity): rule + fixtures + MANIFEST.sha256
checks/check_download_guard.py   thin adapter: config -> pipeline -> CheckResult
checks/check_download_gates.py   Phase 1 audit, independent of the package
```

Rules carried over from the tool-building rules: no personal paths in code (defaults use `%USERPROFILE%` and the known-folder API), settings in `config.json` with a `config.local.json` overlay, bounded work per scan (`max_files`, `max_bytes_hashed`, time limit), cache per file so a 180 s scan stays cheap, logs under the 1.5 GB per-app cap, findings history keyed on marker lines.

## 5. Free projects worth studying (licence noted; none is copied)

| Project | What it shows | Licence note |
|---|---|---|
| ClamShield (orloxgr) | Windows GUI over ClamAV with YARA Forge rules, watched folders, "skip if size and mtime unchanged since last clean scan" | GPLv3: design reference only |
| alexbeatnik/AV | ClamAV then YARA in phases, folder monitor for Downloads and Temp, hash lookups throttled to a free tier | check repo licence before reuse |
| evilsocket/sauron | Real-time created/modified file scan with YARA on Windows (ReadDirectoryChangesW) | check repo licence |
| ProcFilter (googijh, triplekill forks) | YARA on process start with Block/Log/Quarantine values and Event Log output; it uses a driver, which is why we do not copy it | check repo licence |
| MalwareHolmes | Saves email attachments to a folder and watches it: the same "all roads end on disk" idea | check repo licence |
| NASCAN | YARA-Forge rule bundles (core/extended/full) plus quarantine directory, on a NAS | Linux, design reference |
| SigmaHQ `create_stream_hash` rules | Ready-made detections on Sysmon event 15 (downloads from direct IPs, from file-sharing sites, `.url` files) to turn into our TOML signatures | DRL |
| ClamAV, YARA, YARA-Forge | The engines; run as external programs, so no licence mixing | GPLv2 / BSD |

## 6. Privacy and safety

- Everything runs and stays on the PC. No file, hash or URL is sent anywhere; no online reputation lookup. (Windows itself may check certificate revocation when it verifies a signature; that is the operating system, not us.)
- Read-only by default. The only writes are Shield's own files (findings history, caches) and, if you enable it, the quarantine folder.
- Findings carry the hash, the type, the origin host name and the Mark of the Web zone. File contents and full URLs with query strings are not stored.
- Bounded cost: at most N files per scan and a hashing byte budget per scan; huge files are skipped and counted.
- Shield never changes Defender, SmartScreen or ASR settings. Phase 1 only reports them and prints the command you would run yourself.

## 7. Phases

| Phase | Deliverable | Needs your approval |
|---|---|---|
| 1 | `check_download_gates`: read-only audit of SmartScreen, cloud protection / block at first sight, scan-downloads policy, ASR rule modes, attachment policy. Tests, mutants, README. | no (same pattern as `security_baseline`) |
| 2 | `download_guard` package with `FolderSource`, `MotwReader`, `TypeSniffer`, `TypeTriage`, `LocalHashList`, `AlertOnly`, `JsonlStore`, and `check_download_guard`. Alert only. **Built 2026-12-23 (1.2.1.0), off by default.** | no new permission; reads your download folders locally |
| 3 | `SysmonSource` for event 15; `FileCreateStreamHash` rule added to the Sysmon config files. **Built 2026-12-23 (1.2.1.1), off by default; the rule is in the new `sysmon-config-v3.xml` in the Handler folder.** | you apply the config yourself |
| 4 | Optional engines: Defender on-demand scan, ClamAV, YARA. **Built 2026-12-23: Defender on-demand (4a) and ClamAV and YARA as external programs (4b, off by default; output formats and cost confirmed against real ClamAV 1.5.5 and YARA 4.6.0 on 2026-12-23).** | installing ClamAV or YARA is a new program on the PC (Shield installs neither); one ClamAV scan took about 7 s of one core and about 970 MB of memory |
| 5 | Opt-in quarantine responder. **Built 2026-12-23 (1.2.1.1), off by default.** | yes, changes files |

## 8. Known unknowns (not verified)

- Whether Defender on-demand scanning (`MpCmdRun.exe -Scan`) works while Defender is in passive mode next to another antivirus. Test on the PC before relying on it.
- Which mail client you use. Outlook desktop and webmail land files differently; the Content.Outlook path above is only for Outlook desktop.
- Whether the Mark of the Web is written when Outlook attachments are dragged out, on current versions. The 2016 source tested Outlook 2010.
- Real cost of hashing a busy Downloads folder; measure after Phase 2.

## 9. Sources

- Microsoft: Information about the Attachment Manager (support.microsoft.com/help/883260)
- Microsoft Learn: Attack surface reduction rules reference and FAQ (learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference, ...-faq)
- Microsoft: Turn on block at first sight (technet.microsoft.com/itpro/windows/keep-secure/windows-defender-block-at-first-sight)
- Microsoft: Advanced technologies at the core of Defender Antivirus (learn.microsoft.com/microsoft-365/security/defender-endpoint/adv-tech-of-mdav)
- textslashplain.com: Downloads and the Mark of the Web (2016); SmartScreen Application Reputation (2023); Spying on HTTPS (2019)
- MITRE ATT&CK T1553.005 Mark-of-the-Web Bypass (attack.mitre.org/techniques/T1553/005/)
- Sophos: Driving lessons, the kernel drivers in Intercept X Advanced; Sophos Central: Decrypt HTTPS
- Norton support: Email Protection (support.norton.com solution v15457370)
- Kaspersky Endpoint Security: Mail Threat Protection
- Trellix Endpoint Security Web Control; a consumer web-advisor extension page; a forum thread about its download scanning (forum)
- Carné de Carnavalet and Mannan, Killed by Proxy, NDSS 2017
- SANS ISC: Sysmon and Alternate Data Streams (2020); Sysmon community guide, FileCreateStreamHash; SigmaHQ create_stream_hash rules
- GitHub: orloxgr/ClamShield, alexbeatnik/AV, evilsocket/sauron, googijh/procfilter, smadi0x86/MalwareHolmes, Greemty/NASCAN
