# Changelog

All notable changes to EverydayAI-Shield are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/): MAJOR.MINOR.PATCH

---

## [Unreleased]

### Added

- **A gate in front of the Windows tools** (`gate/in_front.py`, card `tool_gate`; off until you switch it on, see [gate/README.md](../gate/README.md)): it looks at each call of an MCP server before it runs. It watches by default. With `--hold` a call that needs your yes waits until you signed it in Shield, and then runs without another question in the chat.
- **More ways of doing the same are known** (`ai_evidence/needs.toml`): deleting, stopping, sending and changing settings in other words need your yes as well, and so does reading a file with keys. A mirror copy (`robocopy /MIR`) deletes in its target; what you signed for a chat covers that when the target is inside its folders.

- **Setting up on a PC that never saw Shield** (`setup.bat`, `first_setup/`, [INSTALL.md](INSTALL.md)): it looks first, says what is in the way and what to do about it, and only then installs, into a Python folder of Shield's own. `setup.bat check` only looks. Every step is timed and logged outside of Shield's folder, the first scan too, and one report without names can be sent when help is needed. Nothing is sent by itself.
- **An error before the window is there** is no longer silent (`start_errors.py`): a box says it, and `logs\start_error.log` has the whole text.

- **Only your own signature counts, and a missing one is noticed** (`own_signature/windows.py`, `lines.py`, `book.py`): a line in the book counts when Windows itself confirms the key behind it. For each signature a short mark stands in Windows' own Application log, where a program without administrator rights can add a line but not change one or take one out. So a book that was cut, replaced or deleted turns the card red, and what you took back stays taken back. **Put my signatures in order** keeps the lines that are right. After a new PIN, one new signature makes the ones before count again.
- **One window and one PIN for everything that waits for your signature** (`to_sign.py`, `sign_window.py`): what chats and products ask for, your scheduled tasks, and your words in the AI Evidence tab are in one list, whichever button you press. What only confirms something is ticked, what allows something new is not. There you can also say no, so that you are not asked again, and take back what you signed. A new check takes part with five short functions.
- **An AI tool can ask in Shield instead of the chat** (`python -m ai_evidence.ask`): within seconds the window for all signatures opens and shows what it wants, why, how often, and exactly the command. Your PIN is the yes. Shield writes the approval, and it counts for that command and for no other. **No** needs no PIN. The tool cannot write down more than you said, because it does not write it down.
- **What you allow a chat stands in the signed book itself,** not in a file next to it. A newer permission ends the one before, whatever happens to the files.
- **Did something else write in Shield's own files?** (`own_files.py`, card `own_files`): what you accept, acknowledge and switch stands in small files. The running Shield remembers what it wrote in each of them, so a line that another program adds, to keep a warning away, turns the card red. It names what was added, taken out or changed, and can put the file back.
- **Command approvals says what it could not see:** "Not fully checked" when the log stands still while the PC is awake, when a source of it could not be read, was cleared or overwritten, when lines cannot be read, and when only the beginning of a long command was kept. The time of the last collection is on the card.
- **An approval that was used for something else stays in sight** (AI Evidence tab): the line says DIFFERS and what it was, also after you signed it, until you say **I know about it**, there or on the card. Each use is kept, so it does not vanish after a day.
- **Where does this program come from?** (`origins.py`) Under a program that starts with Windows and has no signature of its publisher, the card now says who it says made it, what put it on this PC and when (Windows Update, or an installed program), which device probably brought it, whether you ever opened it, and its fingerprint to look it up. The same stands under a program behind an open port that nothing explains. Everything is read on this PC, and it never makes a card better.
- **AI sanity check: ten times faster after the first run.** What was already compared with a pattern is not compared again (`ai_sanity` 0.5.0, `memory.py`). The findings are the same. It is kept in memory only, and holds no text of a command.
- **Project Undo is much faster when many files are gone.** It started git twice for each of them, in every scan. It asks once for all now (`undo/explain.py`): 17 seconds became 0.9 on the project it was measured with, with the same answers.
- **Every scan starts fewer programs.** The names of the programs behind the open ports come from one list and not from one call for each port. Who signed a program is asked again only when its file changed (`publishers.py`). npm is asked once where its folder is, and the packages are read from there (`npm_globals.py`).
- **Packages installed for all projects:** the install scripts of packages with a scope (`@name/tool`) are read too, and all of them are looked at also when there is no MCP config file.
- **Clipboard: a locked PC is no error any more.** Windows lets nobody read the clipboard then, so the card says that it was not checked. It is also read again only when something new was copied, so no PowerShell is started in every scan (`desktop_state.py`).
- **Clipboard: finds more, shows less.** New: Canadian social insurance numbers, card numbers with spaces or dashes, npm and fine-grained GitHub tokens. Card and insurance numbers must have a correct check digit, so an ordinary long number is no warning any more. Of a password or such a number no part is shown. The list of what keys look like is in one place (`secret_shapes.py`), for this check and the environment check.
- **Scheduled tasks are judged by what they start,** also when their name sounds like a well-known company. One that is yours can be signed on the card.
- **What this card means** (`card_help.py`, `card_help.toml`): **Show details** on every card ends with what each colour means for this check, what you do about it, and what its own button does.
- **Clearer answer after "Ask the servers":** it says that every tool is as you accepted it, or how many are new, changed or gone, and what to press. The green card names the number of servers that were not checked.
- **Extensions with optional settings or lists of folders can be asked** for their tools, for example Filesystem and Windows-MCP. A server that can never be asked is named once as such.
- **Security bulletins no longer ask first.** A published weakness that applies here is reported at once, those used in attacks first. **Leave one out...** is there for one that is wrong. A check of your own is on at once too.
- **Parts inside a program:** a weakness in Brotli, OpenSSL and others is now also looked for in Node.js, which carries them in itself (`bulletins/products.toml`).
- **Known answers** (`[[answer]]` in `bulletins/products.toml`): when the public record does not say whether a program has the fix, one block with the fixed versions settles it. Versions that a record writes as `>= 2.45.0, < 2.45.4` are now compared too.
- **Fixed:** after a card's button had finished, the new scan waited until you clicked OK on the message.
- **Sign once what a chat of an AI tool may do** (`chat_permits.py`, `command_targets.py`, card `command_approvals`): a chat asks to delete inside folders and to stop programs that it names, for some days. After your yes and your PIN Shield recognises such a command by its text and does not ask about it. Everything else needs its own yes as before, and so does what cannot be told for certain. It is on by default and covers nothing until you sign; take it back on the card at any time, or switch it off with `recognize_signed_chats`.
- **AI Evidence tab: self-check.** Under each approval stands what Windows' own log says about it: how often it was used, and whether each time was after your yes, for this kind of action and in time. When a command did more than its approval covers, it names what that was.
- **Ack-All** also takes a FAIL or ERROR that is over, and names it first. One that is still there is never included, and only what the question showed is marked.
- **MCP packages**, fixed: a server that is started with `cmd /c npx ...`, `pnpm dlx`, `npm exec` or `uv tool run` is judged like one with `npx`, and a range such as `name@^1.2.3` or `name@1` is not taken for a fixed version any more (`npm_spec.py`). The parameters of a server are not shown on the card, because one can be a key.
- **Programs that start with Windows**, fixed: an entry is expected as Ollama only when it starts Ollama itself, not when the name stands somewhere in the line.
- **Claude Code settings**, fixed: when a settings file cannot be read, the card says "Not fully checked" instead of PASS.
- **Nmap health**, fixed: a script that finds several weaknesses at one port gives one line for each, with its own name and number. Before, only the first was named, and one that this PC does not have could give its name to another.
- **Ollama activity**, fixed: nothing is said about versions behind when the installed version is not known, and a new major version is named.
- **What Shield remembers is safer** (`state_file.py`): every small file is on the disk before it replaces the old one, so a crash of the PC cannot leave an empty one. A file that another program holds for a moment is not mistaken for a damaged one, so what you acknowledged stays.
- **Env secrets**, fixed: a line of the PowerShell history that sets a key is named by its number and is not shown any more, and nothing of a short secret is shown.
- **Project safety**, fixed: after a project folder was copied or put back from a backup, every file counted as not committed. Files are now compared with what git has, by content, and still without starting anything of the project.
- **Tests:** put in folders by feature (`tests/README.md`), and run several at once with `python tests/run.py`. A test can no longer reach the network, the clipboard or the temporary folder of the person at the PC; five asked for real addresses, two replaced what was on the clipboard, and some left folders behind.
- **Sign-And-Recognize**, fixed: two notes that a product wrote at the same moment could be written over each other. Now one is written at a time, also across programs (version 2 of `products/sign_and_recognize.py`; copy it into your product again). A scrap of a note is not reported as a forged one any more.
- **Command approvals** (`checks/check_command_approvals.py`): the card compares the commands of AI tools that Windows logged in the last 24 hours with your approvals log. One that deleted, published, installed or changed something without a valid approval turns it yellow, and **Check and accept** shows it word for word. It asks about nothing from before its first scan.
- **AI Evidence Report**, fixed: a delete in the temporary folder is recognised when its path is put together in steps, and in Python as well; a path that leads out of the temporary folder again (`..`, another drive) is not taken for one any more.
- **Sign your own scheduled tasks** (`task_facts.py`, card `suspicious_processes`): one PIN covers every task you say yes to, with the content of the scripts behind it. They take one line on the card, and a script that is changed later is named. Until now an allowed task was known only by its name and folder.
- **Shorter cards:** programs that start with Windows are counted by publisher when their signature is valid (`publishers.py`), several connections of one program to one address are one line, and an encoded command names the chat that gave it, by its own word.
- **AI Evidence Report 0.9.0: who gave the command, and why** (`ai_evidence/said.py`): a command can say it in one line (`# who: My chat | why: runs the tests`). Windows logs the line with the command, so the report shows how many commands said it, and by which chat. Work in a vendor's cloud stays marked as said only.
- **Sign-And-Recognize** (`products/`, `checks/check_product_notes.py`, `docs/SIGN_AND_RECOGNIZE.md`): a product of yours signs a note for each connection, and Network Beaconing shows it as known and names the product. You allow a product once, with your PIN, and Windows has to confirm that the program was started from the product's own folder (`process_facts.py`). A suspicious site is reported all the same.
- **Sign the approvals an AI tool wrote down** (`signed_approvals.py`, AI Evidence tab): one PIN for all lines you see. A signed line that is changed later turns the card `own_signature` red. AI Evidence Report 0.8.0: *signed* is the strongest kind.
- **Undo looks into settings files:** in a `.json` file every changed setting is compared with your git history, and only those that no commit holds are named.
- **Your own signature** (`own_signature/`, `checks/check_own_signature.py`, `docs/OWN_SIGNATURE.md`): signs a line with a key in Windows Hello, so with your PIN, finger or face, and checks later that it is still what you signed. When a step fails, the message names the step, and a key that Windows already made is used at the next try. The document says where else it would fit.
- **Undo names only what no commit explains** (`undo/explain.py`): a changed file that is exactly what you committed or pushed is counted with its commit and not listed any more.
- **A trusted browser extension is recognised by its number**, not only by its name: another one with the same name is judged like any other.
- **Shield can look at the bulletins by itself** (`look_every_days`, off by default): once a day, in the background. What it finds is on the card at the next scan.
- **Windows accounts** (`checks/check_windows_accounts.py`): a new administrator is a FAIL, a new account or a new Remote Desktop user a WARN, until you accept it with a reason. Read-only, without administrator rights.
- **How to update a program:** for a program with a published weakness the card also shows the winget command, for programs that winget knows.
- **Browser extensions and new ports can be accepted on the card**, with a reason. An extension is accepted with the rights it has now; when it asks for one more, it is reported again. The Nmap card clears at once, without a new scan.
- **Fewer questions about Windows itself:** a service is recognised by its service entry, without administrator rights (`port_owner.py`), and the port of the genuine print spooler is explained.
- **The name of a Windows program is not enough any more:** a listening program that is called svchost.exe or the like, but runs from another place, is a FAIL.
- **How to update a Python package** (`bulletins/upgrade.py`): the card shows which installed packages stand in the way of the fixed version, the command for all of them in one step, and the command to go back.
- **Nothing to do is not a warning:** a published weakness that has no fix yet, in a package Shield needs, is named in the details of a green card. Shield asks for a new look after a week.
- **A button is there only when there is something to decide**, and after each of your decisions Shield scans again, also when a scan is running.
- **Fixed:** a package that Shield itself needs is no longer named as one to remove.
- **Fixed: scans took up to seven times longer, and the window reacted late, when it had been minimised or covered.** Windows 11 slows such programs down. Shield now asks for full speed, for itself and for the programs it starts (`full_speed.py`).
- **AI sanity check asks less** (`ai_proof.py`): a finding that Shield can prove to be harmless is cleared, and the details say why. Only evidence counts, for example that the file was not changed or the program never started. Severity high is never cleared.
- **AI sanity check: every finding can be answered.** What is not a command (an extension switched on or off, several lines together, rows that could not be read) can be explained with a reason. That event is then left out, the next one is reported.
- **Browser extensions:** one that is switched off is a note, not a warning, and each finding names its browser and profile.
- **The button of a check** (Ask the servers, Check the bulletins now, Start from now) is under **Show details** while its card is green.
- **Fixed:** a key found in the Windows registry is masked on the card, like every other key.
- **Fixed: the Check and accept window did not open.** Its variable had the name of the Reviewed button's method. A test now looks for this in every class.
- **Shield's own log** (`app_log.py`, `self_use.py`): it can no longer grow without end (5 MB per file, 50 MB together), a check is written only when it says something else than before, changed settings are written as old -> new, and the start, the end and a refused second start have a line. `--debug [minutes]` writes everything and what Shield itself uses.
- **House rules** (`checks/check_house_rules.py`, `house_rules.toml`): your standing rules for AI agents as patterns, compared with the last commits and, when you switch it on, with the AI Activity log. Add your own in one block.
- **PC settings** (`checks/check_pc_settings.py`, `pc_settings.toml`): warns when disk encryption, Secure Boot, memory integrity, UAC, Remote Desktop or another listed Windows setting is not as it should be. Read-only. The checks from bulletins can look at a Windows setting too (`--setting`).
- **Undo** (`undo/`, `checks/check_project_undo.py`): shows what changed in your project folders since your starting point, one file per page with the lines before and now, and puts a file back when you say so. Off until you switch it on.
- **MCP tool changes** (`mcp_tools/`, `checks/check_mcp_tool_changes.py`): warns when an MCP server changed its tools after you accepted them, with the old and the new text. A server is started and asked only when you press the button and say Yes for it.
- **Security bulletins** (`bulletins/`, `checks/check_security_bulletins.py`): one button compares the public lists of Microsoft, CISA and OSV with this PC and writes drafts of new checks; you switch them on. `python -m bulletins add` makes a check from anything you read. A scan uses no network for it.
- **Quiet start:** the window shows the results of the last scan at once. The first new scan starts after 10 seconds and replaces them when it is complete.
- **Block ChatGPT and Gemini web sites** in Chrome and Edge (`ai_block.py`, `ai_services.toml`): off by default, with the same preview, yes and administrator question as the other AI services, and one click to undo.
- **A check that could not look never says PASS.** When a command gives no answer in time, or a file cannot be read, the card says "Not fully checked" and what was not seen (`engine.not_seen`, `process_utils.could_not_look`). This works for every check, also one you add yourself.
- **Check and accept** on the AI Sanity and AI Activity Chain cards (`review.py`, `review_window.py`): look at each finding with its full text and accept what is yours with a reason. EverydayAI-Handler is no longer needed for this; both programs use the same lists.
- **Fixed: the window could freeze** when two parts of the program wrote a log line at the same moment. Log lines now reach the Live Log tab through a queue (`gui_log.py`). A test starts the real window with real threads.
- **Fixed: a second way the window could freeze or close**: Python could clean up old window parts on a scan's thread. The window now does that itself every 5 seconds (`gui_gc.py`), and the test suite follows the same rule.
- **Faster start**: the window with its tabs and buttons is drawn before the first scan starts, and cards appear while that scan runs, the quick checks first (`RUN_LAST = True` marks a slow check). An open card stays open when a scan redraws the list.
- **AI Evidence tab**: a **Show:** filter (To check, Confirmed, Disputed, All), lines grouped by day with older days folded, and the buttons **I said this** and **I didn't say this** instead of Confirm and Dispute.
- **Copy details** on every Dashboard card: puts the whole card on the clipboard as text.
- **Long cards** no longer stop after 15 detail lines without a word: **Show all (n more)** shows the rest.
- **Recovery sheet** (`recovery.py`, `recovery.toml`): one page to print with what to do, in the right order, when the sign-in of an AI tool may be stolen, with official links per account. A button in the AI Evidence tab.
- **Project safety** (`checks/check_project_safety.py`): warns when many files vanish from a project folder within an hour, when a folder or its git history is gone, and when work was not committed or pushed for days. Read-only.
- **AI Evidence tab** (`evidence_tab.py`, `evidence_view.py`): shows every numbered approval an AI tool wrote down in your name, with your words, what it covers and when it ends. Confirm or Dispute each one, and make the AI Evidence Report with one button. AI Evidence Report 0.7.0: a confirmed approval is the strongest evidence, a disputed one does not count.
- **Agent instruction files** (`checks/check_agent_instructions.py`): looks at the files that tell AI agents what to do for hidden text, harmful lines, and changes that count for all projects. Never shows the text.
- **AI Evidence Report 0.6.0**: answers the four open questions: what left the PC, what AI is allowed to touch, which libraries AI commands asked for, and which AI data is stored here and how it is deleted.
- **Network beaconing** also compares an address with the site names this PC looked up (Windows' own DNS memory). A listed site found that way is a WARN, and an address without a name shows what it was looked up as.
- **Blocking AI services** (`ai_block.py`, `ai_services.toml`, `elevate.py`, `checks/check_ai_service_block.py`): cuts an AI service you do not use off from the network with Windows Firewall rules, from the Configure tab. Ollama is chosen by default; LM Studio, Jan, GPT4All and the ChatGPT desktop app are off. Shield shows every rule, asks, writes your yes down and lets Windows ask for administrator rights before anything changes. The check warns when a rule is missing or a blocked service runs.
- **AI login files** (`checks/check_ai_login_files.py`, `file_access.py`): warns when another account on this PC can read or change the files where AI tools keep their sign-in, or when such a file is in a synced folder or on a network drive. Looks at permissions only, never inside a file.
- **Tamper check for the agent gate's logs** (`gate/chained.py`): each line is tied to the one before it, as in the other logs. `agent_gate_hooks` warns when a line was edited, removed or added by hand, and the AI Evidence Report says it.
- **Agent gate hooks** (`checks/check_agent_gate_hooks.py`): warns when a hook of the agent gate that was connected to Claude Code is gone, cannot work any more, or is switched off by a setting. Read-only, with an Acknowledge button.
- **Approval for check files** (`check_trust.py`, `approve_check.py`): Shield loads only its own unchanged check files (`checks/MANIFEST.sha256`) and files you approved with exactly that content. A new, changed or missing check file is shown on the Dashboard and is not run.
- **Files waiting for a scan engine**: when the eShield On-Demand, ClamAV or YARA budget of a poll is used up, the remaining files wait and are scanned in the next polls, oldest first. The card says how many are waiting.
- **AI Evidence Report 0.5.0 and agent gate**: every request is labelled by operation (run, script, read, create, write, edit, delete, upload, download, install, settings and more) and by topic (security, privacy). The labels are in the gate's log and the answers log, the report counts them, and the trend follows security and privacy (`gate/kinds.toml`).
- **AI Evidence Report 0.4.0 and agent gate**: a yes or no given in Claude Code can be recorded (`gate/answers.py`, an optional second hook) and is linked to the exact action. The gate's own lines now also hold the working folder, the call number, a hash of the action and which approval it needs.
- **AI Evidence Report**, fixed: cleaning up a temporary folder no longer counts as an action that needs an approval, however the folder name was built, and a real delete in the same command is no longer skipped because of it.
- **AI Evidence Report 0.3.0**: links approvals to single actions. `python -m ai_evidence.give` writes down what the owner said, with a number, the kinds of action covered and an end time; the number goes in the command (`# approval A-0007`). The report counts only the actions that need an approval (`needs.toml`) and says how many have a valid one, how strong it is, and why the others do not. `approvals.py`: numbered, limited rows that never grant anything to a program.
- **AI Evidence Report 0.2.0**: works out who started records that name no actor (from process numbers and parent programs), lets the owner teach it a program's name (`--name code.exe="VS Code"`), names days with commits but no AI record, and keeps a trend of five measures (`history.jsonl`, chained). Days before the first record are now called that, and no longer "the PC may have been off".
- **AI Evidence Report** (`ai_evidence/`, first version): `python -m ai_evidence <project folder>` writes one page (and a JSON file) that answers, from records already on this PC, which AI tools are here, what AI did in the project, who approved it, and whether the records can be trusted. It runs only when asked, only reads, sends nothing, is not a check and has no severity. No command text is copied into the page. See `ai_evidence/README.md`.
- **Agent gate** (`gate/`): looks at an AI coding agent's tool call before it runs (package without a fixed version, very new package, web script into a shell, delete of a whole drive or user folder, protection switched off, credential files, changes to the agent's own settings). It only writes a local log; blocking and package age look-ups each need the owner's approval in the approvals log. Not connected to any agent until you add the hook (see `gate/README.md`).
- **AI Sanity 0.4.1**: signature files carry detection data only.
- **Time limit per check** (`check_runner.py`): a check that takes too long is reported as ERROR and the other checks carry on; it is not started again until it has ended. Default 180 seconds (`download_guard` 900), or `time_limit_seconds` in the check's settings. Time the PC spends asleep does not count. The log names the three slowest checks of each scan.
- **Findings as data** (`finding.py`): every result also carries its findings as objects with a stable id. `mcp_injection_exposure` names the exact server entry or rule. The text, the window and the findings history are unchanged; if objects and text ever differ, the text is used.
- **Approvals log** (`approvals.py`): permissions the owner gives or takes back for an EverydayAI program are kept in `%USERPROFILE%\EverydayAI\approvals\approvals.jsonl`, hash-chained, never sent anywhere. A missing, edited or unreadable log means no permission. `python approvals.py` lists it. No feature uses it yet.
- **Private documents guard** (`tests/test_private_documents.py`): the tests fail if an internal document is added to the repository.

### Changed

- **Defender scan of downloads (eShield On-Demand)**: the switch is now also in the Configure tab, inside the `download_guard` row, and has a clearer name. The tray and the tab change the same setting. Both say "paused" while Defender is not the active antivirus, and the switch is greyed out while the download guard is off. The scan itself is unchanged.
- **Add Check tab removed**: it only showed sample code. Custom checks work as before (see "Adding Custom Checks" in the README); **Reload All Checks** is now on the Configure tab.

### Fixed

- **Own files** no longer turns red when a scan is run on the command line beside the window: such a scan leaves the window's helper file alone.
- **Sign with one PIN**: a button ticks the line that you are reading. Before, a question of a chat could be read and stay unsigned, because only its box was not ticked.
- **Claude Code permissions** judged whether Shield runs as Administrator. It looks at Claude itself now.

- **Windows in another language:** the open ports, the connections of AI programs and the scheduled tasks were looked for by English words, so there was nothing to find. They are read by their form now (`connections.py`).
- **Shared settings** held folders of one PC. They are neutral now; your own go into `config.local.json`. Without Nmap its card is "optional" and no warning, and no first port scan starts by itself.
- **Setup** took any Python, also one that is too old, could put the packages into another Python than the one that starts Shield, made no shortcut when the desktop is in OneDrive, and said "Setup complete" in every case.
- **The button for signing** looks like something to do only when something waits. Otherwise it is quiet and says "See what I signed...".

- **Claude Code permissions**: managed settings are read from where Claude Code reads them on Windows (`C:\Program Files\ClaudeCode`, its drop-in folder and the policy registry values), no longer from the old `C:\ProgramData` folder (`claude_settings.py`).

### Added (release 1.2.1.1, PATCH)

- **Sysmon source for the download guard** (`download_guard/sources.py` `SysmonSource` and `CompositeSource`; `sysmon_source`, `sysmon_max_events`, `sysmon_lookback_minutes`, `sysmon_timeout_seconds`, off by default): reads Sysmon event 15 (a named stream was created) through `wevtutil` and, for the web mark (`Zone.Identifier`), adds which program wrote it (`writer` on the stored record, shown as "written by ..." in the details) and the address in the mark (stored without its query string). A file still being written waits in a bounded list until it settles; a file seen by both folder polling and Sysmon is looked at once. When Sysmon is not installed, does not log event 15, or the account may not read its log, the check shows one WARN line and carries on with folder polling. Nothing is installed or changed on the PC; the Sysmon rule is in `sysmon\sysmon-config-v3.xml` of EverydayAI-Handler, which you apply yourself.
- **Opt-in quarantine for the download guard** (`download_guard/responders.py` `Quarantine`; `quarantine`, `quarantine_dir`, `quarantine_min_severity`, `quarantine_max_per_hour`, off by default, switched on only in `config.local.json`): a HIGH finding (or MEDIUM if you ask) in a watched folder is MOVED, never deleted and never over an existing file, to `logs/quarantine` with a `.quarantine` ending, a JSON note beside it and a PowerShell restore command on the record and in the check details. A file that changed since it was looked at, a link, a file outside the watched folders and anything past 20 moves an hour are left alone, and every move and refusal is logged. A failing responder no longer stops a finding from being recorded. Stored records are version 2 (new `writer` and `actions`; older rows still read).
- **AI Sanity 0.4.0** (`ai_sanity/`): rule types `lineage`, `boundary` and `claim`, a run-time `context` for personal settings, and signatures S10 (a shell started by a browser or Office program), S03 (a delete aimed at a folder you mark as protected; reports "not run" until `protected_roots` is supplied) and S04 (a reported file or git action with no trace in the local rows). Calibrated on a week of real logs: S10 skips a browser extension's helper program, S04 judges only steps on the PC.

### Added (release 1.2.1.0, PATCH)

- **Download guard** (`checks/check_download_guard.py`, package `download_guard/`, off by default, alert only): looks at the files that landed in the download folders you name (default: the Downloads folder) and flags the web mark, a type that does not match the name, double and right-to-left-override extensions, disk images, shortcuts, scripts and macro documents from the web, and a missing or broken Authenticode signature on programs from the web. Rules are data in `download_guard/policy.toml`; local bad/allow hash lists; findings kept in `logs/download_guard.jsonl` (size-rotated, no URL queries or credentials). Object design (Source -> Enricher -> Detector -> Responder -> Store) so a SQLite store, a Sysmon event source or an on-demand engine can be added without touching the rest; stdlib only. It supplements the antivirus (Defender or another): nothing is blocked, moved, uploaded or looked up online. `tests/test_download_guard.py`, `tests/test_check_download_guard.py` (70 tests; 98 mutants of the package, all caught). Design: `docs/DOWNLOAD_PROTECTION_DESIGN.md`.

- **eShield On-Demand** (`download_guard/engines.py`, rules E01 and E02, `on_demand_*` settings): a once-per-file scan of new web-marked programs, archives and scripts with the Microsoft Defender command-line scanner (`MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation`), detection only. It runs only while Defender is the active antivirus (`on_demand_scan` `auto`), is bounded per poll, never raises, and a finding is remembered so it is not scanned twice. Enrichers now run stage by stage and detectors may have a `begin(events)` hook.
- **ClamAV and YARA engines** (`download_guard/engines.py`, rules E03-E06, `clamav_*` and `yara_*` settings, both off by default): two more optional second opinions on new web-marked programs, archives, scripts and macro documents. Each starts a program you installed yourself with a fixed argument list; ClamAV treats an old signature database as a failed scan, YARA loads source rules only, programs are never searched on `PATH`, and a setting that is on but cannot work shows as a WARN problem. `EShieldOnDemand` and the two new classes now share one base class for the budget, the memory of verdicts and the file choice. Detection only. Nothing is installed by Shield.
- **Python libraries check** (`checks/check_python_packages.py`, off by default, alert only): watches the libraries named in `requirements.txt` (plus `extra_packages`) in the interpreter that runs Shield; WARN when one is upgraded, downgraded, added or removed by itself or sits below the minimum, with an Acknowledge button; optional `pip-audit` advisory audit (`audit`: off or auto, off by default, sends library names and versions to pypi.org) gives FAIL for an unignored vulnerability and shares `pip-audit-ignore.txt` with CI. State in `history\python_packages_state.json`.
- **Dashboard grouped by status** (`dashboard_view.py`, `everydayai-shield.py`): the check list is shown in groups, worst first (FAIL, ERROR, WARN-RISK, WARN, PASS, SKIP), each with a header and count; a slim bar above the list has a **Show:** drop-down (Show All, Needs attention, or one status, each with its count) and a count summary. PASS and SKIP start folded; click a header (or Enter/Space) to fold or open a group; the folded groups and the last filter are remembered in `config.local.json` (`dashboard_view.collapsed`, `dashboard_view.filter`); the count line says `filter: X, N shown` while a filter is active. Ack-All, the status badge and the tray still use every result.
- **Configure tab grouped by severity** (`config_view.py`, `everydayai-shield.py`): the checks are shown in groups, worst first (CRITICAL, HIGH, MEDIUM, LOW), each with a raised fold button and "n checks, m enabled"; a slim bar above the list has a **Show:** drop-down (Show All, Enabled, Disabled, or one severity, each with its count), a search box (name or description) and a count line. The folded groups and the last filter are remembered in `config.local.json` (`config_view.collapsed`, `config_view.filter`); the search text is not saved. Rows are indented under the badge and the severity word is no longer repeated in every row (columns: name, description, Enabled). A disabled check has a greyed name. Clicking a switch saves it as before and updates the counts without moving the row. `dashboard_view.py` helpers take a section name so both tabs share the same saving code.
- **Tray menu**: a tick item **eShield On-Demand** (switches the scan, and enables the download guard if it was off) and **Restart EverydayAI-Shield** (helper process `restart.py`; waits for the old copy to end so the single-instance guard is free).

- **About box** (`about.py`, `build_info.py`; tray menu **Help > About EverydayAI-Shield** and **Help > Open README**, status-bar link **About (F1)**, key F1): product name, version, source version (the git commit and branch of the folder the program runs from), author, and where help is. **Copy details** puts the rows on the clipboard for a bug report. The commit is read straight from the `.git` folder (no `git` process); a packaged build without `.git` reads `build_info.json` (`{"commit": "<40 hex>", "branch": "main"}`) written by the packaging step. Commits not yet made (edits in the working folder) are not shown.

### Fixed (release 1.2.1.0, PATCH)

- **Suspicious Processes**: an encoded PowerShell command from a tool you accepted (`trusted_encoded_parents`, set in `config.local.json`; parent text and the start of the decoded command must both match) whose only red flag is a web address is now a WARN-RISK with the full decoded text, not a FAIL. A real cradle (download, `iex`, hidden window, bypass) from the same tool is still a FAIL. A FAIL now names what matched (`[matched: ...]`); before, the 90-character preview could hide it.

- **Configure tab layout**: the Enabled box could be pushed out of its row when the window was narrow, because it was packed after a description that never wrapped. Each row is now a grid: severity, name, description (takes the spare width and wraps), Enabled (fixed last column). The scan interval and Save & Apply moved up onto the same line as the "Check Configuration" title, so they no longer sit in a column beside the list.
- **Mouse wheel and keys on the Configure tab**: they did nothing there, because the Dashboard owned the only window-wide wheel and key bindings (Tk keeps one per event, so a second tab binding its own replaces the first). One `ScrollRouter` (`scroll_router.py`) now serves both tabs: events go to the canvas of the tab that is showing, only while its list is taller than the window, and Up/Down/Home/End are left to the scan interval box while it has the focus.

### Added (release 1.2.0.0, MINOR)

- Version: the interface now shows **v1.2.0.0** (it showed a hard-coded v1.0). The number lives in one file, `version.py` (MAJOR.MINOR.PATCH.BUILD; the status bar reads it, and an installer or an About box can read it the same way). A test fails if a version number is typed into the interface code again.
- Status bar: removed leftover text that named another product (typed into the interface code, not detected, so it appeared on every PC). The bar now reads `EverydayAI-Shield v1.2.0.0 | N checks | Last: ...`.
- No third-party antivirus product is named in code, docs or tests any more (a test guards it). What was vendor-specific is now per PC in the git-ignored `config.local.json`: `allowed_processes` (verified by path and signer), the browser-extension `whitelist`. Tests use neutral names (`ExampleAV`).

- CI dependency audit: known findings that cannot be fixed yet are listed in `pip-audit-ignore.txt` with the reason and a review-by date; `audit_ignore.py` passes only the unexpired ones to `pip-audit --ignore-vuln`, and `tests/test_audit_ignore.py` fails after the date, so an exception cannot be forgotten. First entry: Pillow CVE-2026-137940 (ImageMath divide, fixed in Pillow 13.1.0, not released yet; Shield never uses ImageMath).
- Claude Desktop Update card: counts install attempts per target version (events less than 10 minutes apart are one attempt) and shows first and last attempt time and whether it is installed. Only the newest 2 target versions are kept; counting starts at the first scan after this change.
- New form (dark purple / charcoal): compact `[Scan Now]` (raised, light top rim, shadow edge) and a flat status badge at the same height in the header; status badges (FAIL, WARN, PASS and the other statuses) are dark tinted with a 1px coloured border and coloured text, in the header and in every alert row. Tab bar with rounded top corners and a purple accent cap on the selected tab (replaces the stock notebook tabs). "Last scan" is flat text at the right end of the tab row, level with the tab labels; **Acknowledge All** is at the right of the toolbar above the alert list. Alert rows run edge to edge with no gap, a 1px divider between rows and no coloured stripe; **Reviewed** / **Acknowledge** are compact gold raised buttons. The scrollbar stays, now slim and dark, and shows only while the list is taller than the window; the mouse wheel, Up/Down, PageUp/PageDown and Home/End scroll the list on the Dashboard tab. Every button is rounded and raised (darker lower edge, lighter on hover, sinks when pressed, greyed when disabled); status badges are flat, and plain text stays flat, so only buttons look clickable. New `gui_widgets.py` (`RoundButton`, `RoundBadge`, `TabBar`, `AutoScrollbar`), `gui_theme.py`, `tests/test_gui_widgets.py`, `tests/test_gui_theme.py`. "Show details" stays a flat link. Header and window title read "AI Security Monitor Tool".
- Fix: Ack-All now counts and marks seen an unreviewed WARN-RISK the same way the per-card Reviewed button does, so the "Ack-All (N)" number matches the Reviewed buttons. It only records that you have seen it; the acceptance file and its expiry date are not changed. FAIL and ERROR are still never touched. Tests: `tests/test_ack_all.py`, `tests/test_history.py`, `tests/window_audit.py` (counter equals the number of Reviewed/Acknowledge buttons on WARN and WARN-RISK cards).
- Fix: a WARN-RISK (accepted risk) that appears, for example after you switch an MCP server on and scan, now gets its **Reviewed** button like a WARN or FAIL. The findings history did not record WARN-RISK at all, so the card never had a button. WARN-RISK is now tracked (`history.TRACKED`); the card summary says "accepted risk"; Ack-All still never counts or clears WARN-RISK. New tests in `tests/test_history.py` and `tests/window_audit.py`.
- Ack-All keeps its raised, 3-D look when nothing is waiting: a dull amber face with a light top edge, a darker lower edge and the amber border (it was a flat dark box that looked like text). `RoundButton` can now carry a `highlight` in its greyed look; new checks in `tests/window_audit.py`, `tests/test_gui_theme.py`, `tests/test_gui_widgets.py`.
- Dashboard: the button is now **Ack-All** (same function, same amber look and count, for example `Ack-All (3)`). It sits in the header at the far right, after the status badge, at the same height and 8px from it; the empty toolbar strip it used to sit in is gone, so the alert list starts directly under the tab row. The confirmation and warning dialogs still say "Acknowledge All".
- Dashboard: **Acknowledge All** is solid amber again (as before the redesign) while it has something to clear, and the dark tinted amber with an amber border while nothing is waiting; alert rows use about half the vertical padding; an error inside any button or other window callback is now written to the app log (`GUI error: ...`) instead of only to a hidden console; Acknowledge All logs when it finds nothing waiting or is cancelled. New `tests/test_ack_all_flow.py` (button state, confirm, clear, FAIL stays open, cancel).
- Program icon: the red shield with the white E, cropped so the shield fills the whole frame (about 97% of the height, was about 82%) so the E stays readable at small sizes (`icon_img/EverydayAI-Shield.ico`). One file serves the window/taskbar icon, the desktop shortcut, the dashboard header (in front of the tool name, replacing the text shield) and the tray icon, so a fresh clone gets it too. Spares in `icon_img`: `EverydayAI-Shield_ori.ico` (earlier red icon), `EverydayAI-Shield_purple.ico` (half purple, half black design, tried and set aside because the E was too small).
- Dashboard: **Acknowledge All** button (top right of the Dashboard tab, shows how many checks it would clear). After a confirmation listing each check, it acknowledges every waiting WARN (checks with an Acknowledge button) and marks the earlier WARN findings in the history as reviewed. FAIL, ERROR and WARN-RISK are never changed. New `ack_all.py`, `History.review_warnings()`, `tests/test_ack_all.py`, `tests/test_ack_all_gui.py`.
- Dashboard: the **Show details** link now sits in the card header right after the check name (`[PASS] Check name  ▼ Show details`), and its text now switches to **Hide details** when open (the old link never changed).
- `mcp_baseline_drift` check (HIGH): blocks lookalike Playwright MCP packages (name contains
  "playwright" but is not exactly `@playwright/mcp`) and tracks drift of approved, pinned MCP
  packages against a local baseline (version, dependency list with integrity hashes, install
  scripts, config entry). FAIL on any package not on the approved list (lookalikes named as such) and on a
  same-version hash change of the approved package; WARN on all dependency drift, other drift,
  unpinned (`@latest` / range) servers and a missing baseline.
- `approve_mcp_baseline.py`: the only thing that writes `baseline/mcp_baseline.json`
  (supports `--dry-run`, `--yes`). `baseline/` is git-ignored.
- `config.json`: `approved_mcp_packages`, `mcp_project_roots`, `checks.mcp_baseline_drift`.
- README section stating the security scan expects a static pinned version.
- `tests/test_mcp_baseline_drift.py`.
- `mcp_package_integrity` now also matches the exact versions from the March 2026 Axios npm
  compromise (`axios@1.14.1`, `axios@0.30.4`, `plain-crypto-js@4.2.1`) in MCP server specs, global
  npm packages and project lockfiles under `mcp_project_roots`, and FAILs with a credential-rotation
  remediation. New config key `known_compromised_npm_versions`; `plain-crypto-js` added to
  `suspicious_npm_packages`. A bare `node setup.js` postinstall hook is deliberately not flagged,
  because many legitimate packages use it.

### Changed

- Security hygiene (2026-12-09): removed the wildcard rule `Bash(python -m pytest *)` from the
  test project's `.claude/settings.local.json` (flagged as a WARN by `claude_code_permissions`). It had
  most likely been added through the "don't ask again" prompt during the test-fix loop. Only the
  exact rule `Bash(python -m pytest --tb=short -q)` remains. README documents how to avoid it.

- Docs (2026-12-09): README now explains running as Administrator vs a normal user. The dashboard
  belongs in a normal shell, because `claude_code_permissions` FAILs when the session is elevated
  (the wildcard rule was only a WARN). Admin is needed only for the service install and
  `run_tests_admin.bat`. This corrects an earlier note that said the wildcard caused the FAIL.

- Docs (2026-12-09): corrected wording about the March 2026 Axios incident. It was a supply chain
  attack on a general JavaScript library (maintainer account hijacked; axios@1.14.1 and
  axios@0.30.4 added the hidden dependency plain-crypto-js@4.2.1, which installed a RAT), not an
  attack on the Claude MCP ecosystem. Docs and comments wording only in this entry; the detection
  changes are listed under Added.

### Planned

- .exe packaging via PyInstaller
- REST API endpoint for external monitoring integration
- Email / Slack alerts on FAIL status
- Auto-update for suspicious_npm_packages from threat feed

---

## [1.0.0] - 2026-04-03

### Added

**Core Program**
- `engine.py` - CheckResult dataclass, CheckRegistry (auto-discovers check modules),
  ScanEngine (threaded scheduler with callback system), Logger (rotating file + console)
- `config.json` - centralized configuration for all checks, threat lists, scan interval,
  log retention, known safe ports, suspicious domains, and MCP paths
- `everydayai-shield.py` - Tkinter GUI dashboard with system tray icon (pystray),
  tabbed interface (Dashboard, Live Log, Configure, Add Check), card-based results display
  with expandable details and remediation guidance
- `everydayai-shield_service.py` - Windows service wrapper (pywin32) and
  standalone headless CLI runner
- `setup.bat` - one-click installer for dependencies and desktop shortcut

**Security Checks (9 total)**
- `check_mcp_package_integrity` [CRITICAL] - MCP npm supply chain attack detection,
  postinstall hook scanning, known malicious package list (looks for attack patterns like those in the
  March 2026 Axios npm compromise; it does not match the compromised versions)
- `check_env_secrets_exposure` [CRITICAL] - API key detection in environment variables,
  .env files, PowerShell history, Windows Registry; values masked in output
- `check_ollama_exposure` [HIGH] - Detects Ollama bound to 0.0.0.0 vs localhost,
  checks OLLAMA_HOST environment variable
- `check_claude_code_permissions` [HIGH] - Audits Claude Code CLI config for autoApprove,
  unrestricted Bash tool, admin elevation, dangerous CLAUDE.md patterns
- `check_localhost_port_scan` [HIGH] - Detects ngrok tunnels, unexpected AI-spawned
  services, ports bound to 0.0.0.0; Windows system process safelist to reduce noise
- `check_network_beaconing` [HIGH] - Monitors AI process outbound connections against
  known safe and suspicious domain lists; reverse DNS enrichment
- `check_suspicious_processes` [HIGH] - Scans scheduled tasks, registry Run keys, and
  running PowerShell for encoded command obfuscation (uses CIM instead of deprecated wmic)
- `check_browser_extension_audit` [MEDIUM] - Three-tier permission model (HIGH/MEDIUM/INFO);
  flags debugger, nativeMessaging, clipboardRead, proxy, management permissions by name
- `check_clipboard_exfil` [MEDIUM] - Detects API keys, GitHub tokens, private keys,
  Slack tokens, SSN patterns, and credit card numbers in clipboard; values masked

**Test Suite (153 tests)**
- `prerequisites.py` - system requirement detection with informative skip messages
- `conftest.py` - shared fixtures, session-level prereq report, skip decorators
- `test_engine.py` - unit tests for CheckResult, CheckRegistry, ScanEngine, Logger, Config
- `test_check_ollama.py` - PASS and FAIL scenarios for Ollama exposure check
- `test_check_env_secrets.py` - parametrized secret pattern detection tests
- `test_check_ports.py` - Windows system process safelist validation
- `test_check_browser.py` - permission tier logic and extension name visibility
- `test_check_clipboard.py` - secret pattern detection with real clipboard via PowerShell
- `test_check_claude_code.py` - standard user and admin elevation scenarios
- `test_check_mcp.py` - all 5 known-bad packages parametrized; fake MCP config fixtures
- `test_check_processes.py` - CIM-based PowerShell detection (wmic removed in Win11 26200)
- `test_check_network.py` - safe domain allowlist validation
- `test_integration.py` - full scan wiring with threading.Event-based waits (no time.sleep)
- `test_cli_smoke.py` - syntax validation, run() function presence, log file creation
- `pytest.ini` - HTML + JUnit XML reports, custom markers, live log output
- `run_tests.bat` - one-click runner with prereq check and auto-open HTML report

### Fixed

- Hyphenated Python class names (`EverydayAI-ShieldService`, `EverydayAIShieldApp`)
  replaced with valid identifiers throughout
- `wmic` process enumeration replaced with `Get-CimInstance Win32_Process` via PowerShell
  (wmic removed in Windows 11 Build 26200+)
- Logger handler deduplication causing log files not to be created in test context;
  resolved with unique logger names per test
- Scan timing race conditions in tests replaced with `threading.Event` + 30s/45s timeouts
- Browser extension audit false positives: `tabs` and `bookmarks` permissions demoted
  to informational (INFO tier), no longer trigger FAIL
- Localhost port scan false positives: Windows system process safelist added
  (svchost, lsass, wininit, services.exe, Lenovo); Lenovo-specific ports
  (50715, 9080), Ollama ports (11434, 60104), and Windows ports (5040, 7680) added
  to default safe list
- `{checks,logs,assets}` bash brace expansion artifact removed from package

### Technical Decisions

- Pytest chosen over Robot Framework for primary test layer: all check logic is pure Python;
  pytest parametrize, fixtures, and monkeypatch provide cleaner test isolation than RF keywords
- `threading.Event` used throughout integration and engine tests instead of `time.sleep`
  to avoid flaky timing-dependent failures on real system scans (~10-15s on Lenovo 83JE)
- Real Windows system calls used (no mocks): `netstat`, `tasklist`, `reg query`,
  `Get-CimInstance`, PowerShell clipboard; provides highest-fidelity threat detection
- Admin elevation test separated into dedicated elevated terminal session; never mixed
  into standard test run to preserve correct operating mode separation
- Three-tier browser extension permission model (HIGH/ELEVATED/INFO) to reduce
  false positive rate while preserving detection of genuinely dangerous permissions

---

## How to Update This File

When making changes to EverydayAI-Shield:

1. Add an `[Unreleased]` entry at the top describing your change
2. When ready to version, rename `[Unreleased]` to `[X.Y.Z] - YYYY-MM-DD`
3. Open a new `[Unreleased]` section above it
4. Commit both the code change and the CHANGELOG update together

### Version Bump Guide

| Change type | Version bump | Example |
|---|---|---|
| New check added | MINOR | 1.0.0 -> 1.1.0 |
| Bug fix in existing check | PATCH | 1.0.0 -> 1.0.1 |
| New run mode or major feature | MINOR | 1.0.0 -> 1.1.0 |
| Breaking config change | MAJOR | 1.0.0 -> 2.0.0 |
| Test suite changes only | PATCH | 1.0.0 -> 1.0.1 |
| REST API endpoint added | MINOR | 1.0.0 -> 1.1.0 |
