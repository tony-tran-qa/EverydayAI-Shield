# EverydayAI product family: purpose and direction

Status: Draft 1, 2026-12-15. Owner: project owner. Keep this file identical in both projects (EverydayAI-Shield and EverydayAI-Handler); change it in one place, then copy it to the other.

## 1. Shared goal

**AI-centric protection and security.** Reduce the exposure that AI tools create on a working computer (assistants, MCP servers, local models, coding agents and their configuration, credentials and network behaviour), and make anything unexpected quick to investigate and prove.

The two products serve that one goal from two sides:

| | EverydayAI-Shield | EverydayAI-Handler |
|---|---|---|
| Role | **Protect.** Continuous scanning of the machine for AI-specific gaps and vulnerabilities, with a clear verdict and guidance to close each gap | **Investigate and build.** Dynamic investigation, scheduling and a development bench that supports security work and the detection of new risks |
| Question it answers | "Is this machine exposed right now, and what do I fix?" | "What exactly happened, why, and how do we detect it next time?" |
| Mode | Always on, automatic, low footprint | On demand and scheduled, evidence-first, approval before any change |
| Output | Check results, severity, remediation guidance | Evidence bundles, defect reports, candidate detections and risk signatures |

Shield does not replace antivirus (it complements it by covering AI-specific attack surface). Handler is not a monitor; it is the supporting tool that produces the evidence and the new detections Shield acts on.

**Secondary goal (Handler): a QA testing and investigation tool, especially for security software and networking companies.** Handler is also useful on its own, with or without AI tools in the picture. QA and support teams at security software and networking vendors need to reproduce and root-cause crashes, hangs, memory leaks and performance problems in agents, services and drivers, and to hand engineering a defect that already carries its evidence: dumps, tool logs, Event Log entries, environment, a timeline and a defect report. Handler is built so that investigation is repeatable, bounded in footprint and safe to run on a test or production-like machine. The AI-centric protection goal stays primary; this goal shapes how Handler is built (generic tools, evidence-first, vendor-neutral). Use only on systems you own or are authorized to test.

## 2. How the two work together

1. **Observe.** Shield scans and reports. Handler's recorder and Event Log searches capture what happened around an incident.
2. **Investigate.** Handler collects evidence (dumps, logs, device and process history), analyses it and keeps it together with a defect report.
3. **Define a signature.** A confirmed finding becomes a candidate detection: what to look for, where, and what it means.
4. **Validate.** Handler replays saved evidence against the candidate to measure missed detections and false alarms before anything ships.
5. **Deploy.** The validated signature becomes a Shield check (or a change to one), with severity and remediation text.
6. **Verify and track.** Shield confirms the gap is closed; the finding stays in the findings register with its status (open, accepted, fixed) and is never deleted.

## 3. Scope

In scope: one Windows machine and the AI tools on it; read-only observation first; local processing only.

Out of scope: scanning other people's systems or networks; sending data off the machine; changing the system without the owner's approval; replacing endpoint protection.

## 4. Principles (both products)

- **Local-first and private.** Nothing leaves the machine. No personal data in tracked files; settings and data stay local and git-ignored, with generic defaults in code.
- **Read-only by default, approval for change.** Every change is previewed, applied only after approval (one action per approval), recorded with before and after values, and reversible where possible. Dump Setup is the reference model.
- **Evidence integrity.** Evidence is never edited. Findings are never deleted; their status changes.
- **Resource-safe.** Bounded logs and output, retention limits, bounded memory and CPU, single instance, and a debug mode that watches the tool itself for leaks.
- **Consistent logging.** Size-rotated log, lifecycle lines, every change logged as one line, state changes rather than repeats.
- **Tested and honest.** Automated tests for logic; each release states what was tested on screen, what only in a hidden window, and what was not tested.
- **Settings survive cleanup.** Local config file outside caches, corrupt files kept, unknown keys fall back to defaults.

## 5. Risk signature mapping

Each detection (a Shield check, or a Handler finding that is not yet a check) is recorded as a signature with:

| Field | Meaning |
|---|---|
| id, name, description | Stable identifier and plain-language statement of the risk |
| data source | Where the evidence comes from (config file, process, registry, log, network, event) |
| detection logic | What is matched, including thresholds |
| severity and impact | Low to Critical, and what an attacker or fault gains |
| false-positive notes | Known benign causes and how to tell them apart |
| framework mapping | Tags to MITRE ATLAS and MITRE ATT&CK techniques, and to OWASP Top 10 for LLM Applications and OWASP Top 10 for Agentic Applications categories |
| evidence sample | A saved, non-personal sample used to validate it |
| status | candidate, validated, active, retired |
| owner, dates | Who maintains it, when created, last validated, last changed |

Mapping to public frameworks makes coverage measurable (which categories have a detection, which do not) and keeps the work comparable with industry practice. The frameworks change over time; the mapping records the version used.

## 6. Direction (themes, not commitments)

**Shield**
- Now: modular checks for AI tool configuration, MCP supply chain, secrets exposure, exposed local services, network behaviour and persistence, with severity and remediation guidance.
- Next: logging standard parity with Handler (rotation, change lines, status-change lines, debug mode); framework tags on every check; the fix framework (section 7) with the first low-risk fixes.
- Later: more fix types as each is validated; import of validated signatures from Handler; tool-call audit and alerting for AI agents.

**Handler**
- Now: ProcDump runner, Event Viewer searches, Flight Recorder (memory and audio device sampling), Dump Setup, evidence bundles and defect reports, Teams log device lines, self-monitoring.
- Next: scheduler for saved investigations and searches (no overlap, time limit, least privilege, approval when created); logging standard parity; signature records stored with their evidence samples.
- Later: detection workbench (capture, candidate signature, replay against saved evidence, false-positive report, export to Shield); AI-specific investigation tools (agent and MCP activity, configuration history).
- Direction for the QA and investigation goal (security software and networking): soak and leak runs for agents, services and drivers; sampling of connections, listening ports and service state during a test; wrappers for trace and capture tools with bounded output; side-by-side comparison of two runs or two builds; evidence bundles that attach cleanly to a defect tracker.

## 7. Closing gaps: what Shield must do

Today Shield detects a gap and gives remediation guidance. Closing the gap is the next capability. It is built as one **fix framework**, not as one-off scripts, so every fix follows the same safe workflow.

**Required behaviour (every fix)**

1. **Explain.** Say what is wrong, why it matters and what the fix changes.
2. **Preview.** Show the exact change, with before and after values. Nothing is written in preview.
3. **Approve.** One approval per fix (or per clearly named group), given by the owner. Never automatic.
4. **Back up.** Record the original state before changing it (the Dump Setup baseline is the model: a local file, never overwritten, with history).
5. **Apply.** Make only that change, elevated only if the fix needs it.
6. **Verify.** Re-run the originating check and show the result; if it still fails, say so and offer undo.
7. **Log and track.** One log line with the actual values, and the finding's status updated in the findings register.
8. **Undo.** Every fix is reversible from the recorded original, or is marked irreversible and needs an extra confirmation.

**Fix classes**

| Class | Meaning | Examples |
|---|---|---|
| A. Guided | Instructions only; Shield changes nothing | Rotate an exposed API key, review a browser extension, close a port by disabling a service |
| B. Approved fix | Preview, approval, backup, apply, verify, undo | See the table below |
| C. Never automatic | Too risky or too context-dependent to automate | Deleting software or data, killing processes, updating packages, changing another vendor's security product |

**Candidate fixes for the current checks (each starts as class A and moves to B only when validated)**

| Check | Candidate fix (class B unless noted) |
|---|---|
| `ollama_exposure` | Set the Ollama host setting to loopback for the user; undo restores the old value (a restart of Ollama is shown as a step) |
| `claude_code_permissions` | Remove bypass mode and wildcard shell allow rules from the settings file; the file is backed up and the change shown as a diff |
| `mcp_injection_exposure` | Disable a high-privilege MCP server entry in the configuration; the owner may choose to keep it on (an accepted finding) |
| `mcp_baseline_drift`, `mcp_package_integrity` | Pin a package to the approved exact version in the configuration; remove an unapproved entry. Never installs or updates packages (class C) |
| `env_secrets_exposure` | Redact matching lines in shell history with a backup; moving secrets out of plaintext files is guided (class A); rotation is always the owner's step |
| `localhost_port_scan`, `network_beaconing` | Add a named Windows Firewall rule (block inbound on a wildcard-bound port, or block an outbound destination); one-click removal of the rule |
| `suspicious_processes` | Disable a flagged scheduled task or Run key entry after exporting it; undo re-enables it |
| `clipboard_exfil` | Clear the clipboard now |
| `browser_extension_audit`, `ollama_activity`, `nmap_health` | Guided only (class A) |

**Features this needs**

- **Fix catalog.** Each fix is a declared record: id, the check it belongs to, class, target, preview text, required rights, restart needed, reversible, verification step. New fixes are added as data plus a tested handler.
- **Fix history and undo store.** A local, git-ignored file holding originals and every applied or undone fix, like the Dump Setup baseline.
- **Findings view with a Fix button.** Per finding: Explain, Preview, Apply, Undo, Verify. Also a command-line preview (`--fix-preview`) for headless use.
- **Per-fix enable list in settings.** A fix is off until the owner turns it on; the default is guided only.
- **Safe execution rules.** Dry run by default; the Windows service and any scheduled run report only and never apply a fix; an allowlist of fix types; no downloads; a kill switch that disables all fixes.
- **Fake system store for tests.** Registry, files and firewall access go through an interface with an in-memory fake, so every fix is tested for preview, apply, verify and undo without touching the real system (the Dump Setup pattern).
- **Handler support.** Handler validates a fix before it ships (replays saved evidence, checks the verify step, looks for side effects) and investigates when a fix breaks something.

**Done means, for each fix:** preview, backup, undo and verification are implemented and tested; the log line and register update exist; it is documented; and it has been run once on a real machine with the owner's approval.

### Planned check: DLL integrity baseline (added 2026-12-16, not started)

Detect DLLs that were added, removed or changed since an approved baseline.

- **When it runs:** only when the owner starts it manually, or as part of a full scan. Never on a routine or scheduled run.
- **Baseline:** path and SHA-256 per DLL, stored locally and git-ignored; created or replaced only on the owner's approval (for example after Windows Update).
- **Folders:** configurable; starts with the top level of `C:\Windows\System32`. Application folders and user-writable folders can be added.
- **Report:** added, removed and changed files, with the signature status of each added or changed file. Report only, no automatic fix.
- **Limits:** detects only changes made after the baseline; Windows Update causes expected differences.
- **To decide:** optional password-protected (AES-256) copy of the baseline for off-machine backup, made by the owner. Shield sends nothing by email.
- **Before release:** measure run time, CPU and baseline file size.

#### Notes: what Windows and a general antivirus already do (2026-12-16, to research further)
These are working claims, not verified on this laptop.

| Claim | Source | Still to check |
|---|---|---|
| `sfc /verifyonly` (admin) checks Windows protected system files without repairing them. | https://learn.microsoft.com/windows-server/administration/windows-commands/sfc | Does it report a new DLL added to System32? Assumed no, not tested. It is not expected to cover third-party app folders. |
| Smart App Control judges apps when they try to run (cloud reputation, then signature). It is not a change detector. | https://support.microsoft.com/kb/5008908 | How it treats DLLs loaded by an allowed app. |
| Consumer antivirus suites scan files in real time when they are accessed and look for threats. | Vendor help page (older version); the product name and link were removed from this project. | Behaviour monitoring and cloud threat intelligence in the current version of the product actually installed. |
| A consumer antivirus suite has no baseline-and-compare feature. | None. Only "none found" in a quick search. | Check the documentation and settings of the product actually installed. |

## 8. Measures of success

- Time from incident to root cause, and share of incidents with a complete evidence bundle.
- Share of detections with a validated evidence sample and a framework mapping.
- False-positive rate per signature, and age of open findings.
- Footprint of each tool (disk, memory, CPU) staying inside its stated limits.
- For the QA goal: time to a reproducible defect with evidence, and the number of investigation types that run from a saved, repeatable definition.

## 9. Governance

- Decisions that change scope or direction are added to this file with the date.
- Each release updates the README and the build notes, and records open items and untested areas.
- Findings live in one register (a CSV with one row per finding); status changes, rows stay.

## 10. Reference frameworks

- MITRE ATLAS: https://atlas.mitre.org/
- OWASP GenAI Security Project, Top 10 for LLM Applications: https://genai.owasp.org/llm-top-10/
- MITRE ATT&CK: https://attack.mitre.org/

## Rule: design features holistically (2026-12-17)
Before adding a feature, check what already exists and is enabled (recorder, incident snapshot, tracing, logs, tickets,
saved settings, the other app) and build on it. State how the new feature connects, what it costs, and how it is turned on and off.
