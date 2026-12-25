# AI Evidence Report

Shows, from records this PC already keeps, how AI was used in one project. For a release, a client question or an audit.

    python -m ai_evidence C:\Work\MyProject
    python -m ai_evidence C:\Work\MyProject --days 7
    python -m ai_evidence C:\Work\MyProject --from 2026-01-01 --to 2026-01-31 --out D:\Reports

The page and a JSON file go to `%USERPROFILE%\EverydayAI\ai_evidence`. The same project and period use the same file names, so a second run replaces the first.
Reports are never deleted automatically.

It is not a check: it is not part of the scan, has no severity and sends no alert. It reads files, starts no program and uses no network.

| Question | Where the answer comes from |
|---|---|
| 1. Which AI tools, models and MCP servers are here? | Program files, settings files, editor extensions, Ollama's model folder |
| 2. What did AI do in this project? | The AI Activity log kept by EverydayAI-Handler, the agent gate's log, and the commit dates in the project's own Git log file |
| 3. Who approved it? | The approvals log (`approvals.py`) |
| 4. What left the PC? | The direction and the labels in the same records. Which way a record went is the AI tool's own word |
| 5. What is AI allowed to touch? | Claude Code's settings (counts and tool names, never a rule's text) and the MCP servers that are on |
| 6. Which libraries did AI add? | The package names in the AI tools' install and run commands |
| 7. Can the records be trusted, and how far back do they go? | The hash chain over the AI Activity log, the approvals log and the agent gate's logs |
| 8. What AI data is stored here, and how is it deleted? | Number, size and dates of the files in the places where AI tools keep chats, history and models. No file is opened, nothing is deleted |

**Results.** *Shown*: every source was there and readable. *Partly shown*: something is missing, and the answer says what. *Not shown*: there is no usable record.
No result says that anything complies with a law or standard.

**Approvals.** Only some actions need one: publishing, deleting a folder, installing, changing settings, services and tasks, sending data out, administrator rights, reading a file with keys, and reading
the owner's activity log. The rules are in `needs.toml`. When the owner says yes in a chat, the AI tool writes it down and gets a number:

    python -m ai_evidence.give --words "Push without asking for 90 minutes" --covers push --scope "MyProject, branch main" --hours 1.5
    python -m ai_evidence.give --take-back A-0007 --words "stop"

It then puts the number in each command it covers, as a comment: `# approval A-0007`. The report links the two when the approval says yes, covers that kind of action, had started,
had not ended and was not used up. An approval lasts 24 hours at most. These rows are evidence only: they never let a program do anything.
A row written this way is *reported*, the weakest kind, because the one who acts also wrote it.
In Shield's **AI Evidence** tab the owner checks each one: *signed* (with the PIN, finger or face) is the strongest kind, then *confirmed*, and a *disputed* one does not count.

**Asking in Shield instead of the chat.** Then nobody has to write down what the owner said:

    python -m ai_evidence.ask --who "My chat" --covers service --scope "restart the demo" --why "it then uses the new version" --command-file restart.ps1 --wait 300

Within seconds Shield shows the question and exactly the command in that file. When the owner signs it, Shield writes the approval and the tool gets its number. The approval counts for that
command and for no other: one more space at the end does not matter, one other word does. Without `--command-file` it covers every command of these kinds, and the question says so.
The exit code is 0 for yes, 3 for no and 4 when there is no answer yet; `--look` with the number of the question looks again. A question waits for an hour in `%USERPROFILE%\EverydayAI\questions`,
and is gone as soon as it is answered. Such a row is signed from the start, and it is compared with what was signed: a row that says more than that does not count.

**Claude Code.** When its answers are recorded (see `gate/README.md`), a question that was asked and then ran counts as a yes that a program *saw*. It is tied to the exact action: another
command does not inherit it. Asked and not run is a no, or cancelled. Ran without a question means a setting allowed it, and that is not counted as your approval.
The yes is worked out from the records; the agent does not state it.

**Who and why.** Two chats of one AI tool look the same to Windows. So each command can say which chat gave it, and why, in one line at its start:

    # who: My chat | why: runs the tests

Windows logs the command with that line, in a log the AI tool does not write. *Said and seen* is a known command. *Seen and not said* is one to look at. The line alone proves nothing: it is
the AI tool's own word. Shield's card `command_approvals` does the same at every scan: it names a command that needed your approval and has none. Work in a vendor's cloud is *only said*, since nothing on this PC can see it; check the files that came from there instead. The page shows the names and never the reason.

**Who started it.** Many records name no actor. The report follows process numbers: what an AI tool's command started is counted as started by AI, for 30 minutes.
Programs it knows (Shield, the Handler) are counted under their own name. The rest stays *unexplained*, listed by the program that started it. If you recognise one, teach it:

    python -m ai_evidence C:\Work\MyProject --name code.exe="VS Code"

The name is kept in `names.json` in the report folder and shown as "named by the owner". The report never makes up a name by itself.

**Trend.** Each run adds one line to `history.jsonl` in the report folder (about 100 to 150 bytes per day of the period). The page shows its measures, then and now, and the last 31 days:
records whose origin is known, actions that needed an approval and have one, records covered by the tamper check, days with commits but no AI record, and days without records.
AI actions about security and about privacy are counted too (`gate/kinds.toml`).
It compares with the newest report from an earlier day. Days whose log was deleted since stay in the trend. The lines are chained, so an edited history shows.

**How a record is tied to the project.** Its command or parent must name the project folder in full, or the folder's name as a whole word (names under 6 letters need the full path).

**Privacy.** The page can be shown to someone else, so it holds counts, names, versions and dates. It leaves out command text, server arguments and keys, full folder paths, and the
questions behind an approval. The scope written in an approval is shown. Read the page before you share it.

**Fingerprints.** The last chain value of each day file is listed. Keep a copy of the page somewhere else: if a finished day's log is changed later, its value no longer matches.

| File | Role |
|---|---|
| `model.py` | Answer, period, and how a text is matched to the project |
| `origin.py` | Who started a record that names no actor, and the taught names |
| `linking.py`, `needs.toml`, `give.py` | What needs an approval, the match with the approvals log, and the command that writes one down |
| `said.py` | The line with which a command says who gave it and why |
| `prompts.py` | What the owner answered in Claude Code |
| `trend.py` | The history file and the trend |
| `inventory.py`, `activity.py`, `trust.py` | Questions 1, 2, and 3 and 7 |
| `moves.py`, `reach.py`, `storage.py` | Questions 4 and 6, 5, and 8 |
| `report.py`, `page.css` | The page (no script, nothing loaded from the internet) and the JSON file |
| `__main__.py` | The command |
