# Agent gate

Looks at an AI coding agent's tool call **before** it runs, through the agent's own hook (Claude Code `PreToolUse`). Standard library only.

**It watches by default.** Each call becomes one line in a local log with what the gate would have said (allow, ask, deny). The agent is not told anything and nothing is blocked.

| Rule | Looks for | Would say |
|---|---|---|
| G01 | A package fetched and run in one step (`npx`, `uvx` ...) without a fixed version | ask |
| G02 | A package version younger than 3 days, or a package that did not exist 30 days ago | deny / ask |
| G03 | A package the registry does not have, or one taken from a web or git address | deny / ask |
| G04 | A script from the web piped into a shell | deny |
| G05 | A recursive delete aimed at a drive, the user folder or the Windows folder | deny |
| G06 | Antivirus, firewall or logging being switched off | deny |
| G07 | Reading a credential file, including AI tools' sign-in files | ask |
| G08 | Changing the agent's own permissions, hooks or MCP servers | ask |

G04 to G08 are data (`rules.toml`); the ages are in its `[settings]`.

## Two permissions, both off

Both are read from the approvals log (`approvals.py`) at every call. No valid row means no.

| Action | Allows |
|---|---|
| `look_up_package_age` | Asking `registry.npmjs.org` or `pypi.org` for the publish date (only the package name is sent, to the registry the install itself would use). Without it G02 and part of G03 do nothing |
| `gate_block_commands` | Really answering ask or deny |

## Switching it on (Claude Code, Windows)

Add this to the `hooks` part of `%USERPROFILE%\.claude\settings.json`, with your own paths, then start a new session:

```json
"PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "C:\\path\\to\\python.exe",
  "args": ["-B", "C:\\path\\to\\EverydayAI-Shield\\gate\\hook.py"], "timeout": 15 }] }]
```

**Record your answers too (optional).** A second program notes when Claude Code asked you and whether the action then ran. The AI Evidence Report uses it to say which actions you approved.
It says nothing to the agent and can never answer a question for you. Add all three, beside the block above:

```json
"PermissionRequest": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "C:\\path\\to\\python.exe",
  "args": ["-B", "C:\\path\\to\\EverydayAI-Shield\\gate\\answers.py"], "timeout": 15 }] }],
"PostToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "C:\\path\\to\\python.exe",
  "args": ["-B", "C:\\path\\to\\EverydayAI-Shield\\gate\\answers.py"], "timeout": 15 }] }],
"PostToolUseFailure": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "C:\\path\\to\\python.exe",
  "args": ["-B", "C:\\path\\to\\EverydayAI-Shield\\gate\\answers.py"], "timeout": 15 }] }]
```

Undo: remove the blocks. Shield's `agent_gate_hooks` check then warns once; press Acknowledge.

**Labels.** Every request is labelled in both logs: run, script, read, create, write, edit, copy, delete, download, upload, install, settings, cloud (its content goes to the AI in the cloud), agent, and the two topics
**security** and **privacy**. One request can have several. The rules are in `kinds.toml`; they look at the command, the path, the address and the tool's name, not at a file's content, so a label is a
hint and can be wrong. Add your own patterns in `%USERPROFILE%\EverydayAI\gate\kinds.local.toml`, for example `privacy = ['my private folder']`. The AI Evidence Report counts requests by label and follows
security and privacy in its trend. See what it saw: `python -m gate.report 7`.

## In front of the Windows tools (`in_front.py`)

The part above sees Claude Code. Claude Desktop uses its tools through **MCP servers**, and has no such hook. So a second gate stands between the two: the AI tool starts `in_front.py`, and `in_front.py` starts the server and hands every message on.

**It watches by default** too: every call becomes one line in the log, and runs as before. With `--hold` it also acts:

1. A call that needs no yes runs at once. So does one inside what you signed for that chat (Command Approvals).
2. A call that needs your yes waits. Shield opens its window and shows exactly what would run. After your PIN it runs, without another question in the chat. **No** needs no PIN.
3. Without an answer in 50 seconds the AI tool is told to send exactly the same call again after your yes. Your question waits for an hour.
4. What G04, G05 and G06 name never runs.

Only what **you signed** opens it. An approval that an AI tool wrote down itself does not. When the gate itself fails, a call that it could not judge does not run.

What a tool does is said as a command first (`tools.toml`), so the same rules fit all of them: a delete by the file tool is a delete, a changed registry value is a setting, and text that is typed into a window is judged as well.

**Try it, change nothing:** `python gate\in_front.py --find "Windows-MCP" --show-settings` prints the block for the AI tool's settings, and starts nothing.

**Switching it on (Claude Desktop).** This changes the settings of another program, so do it yourself:

1. Put the printed block in `%APPDATA%\Claude\claude_desktop_config.json` (keep a copy of the file).
2. Switch the extension itself off in Claude Desktop, Settings, Extensions. The gate still finds and starts it. Shield's `tool_gate` card warns while both can be used.
3. Quit Claude Desktop (icon next to the clock) and start it again.

Begin without `--hold` for a few days and look at the card. Undo: take the block out and switch the extension on again.

## Footprint

Log: `%USERPROFILE%\EverydayAI\gate\gate-YYYY-MM-DD.jsonl`, about 0.6 KB per call (estimate), kept 365 days, hash-chained. Secrets are masked and the command is cut at 400 characters. Each line also holds the working folder, the call number, a hash of the exact action and the kinds of approval it needs. Answers: `answers-YYYY-MM-DD.jsonl`, about 0.4 KB per event (estimate), 365 days, hash-chained, with no command, file name or result in it. Calls of MCP tools: `tools-YYYY-MM-DD.jsonl`, about 0.5 KB per call (estimate), 365 days, hash-chained; of typed text only the length. Package dates: `package-dates.json`, at most 2,000 entries.

**Tamper check.** Each line in both logs carries a value made from the line before it, and `chain-heads.json` remembers where each file ends. A line that was edited, removed or added by hand, a cut-off end and a deleted day file show up: the `agent_gate_hooks` check warns (last 14 days), and the AI Evidence Report says it and then does not use the answers. Lines from before the chain started are not counted as a problem.

The gate reads what the agent asks for. It is one layer beside your antivirus and the other Shield checks, not a sandbox.
