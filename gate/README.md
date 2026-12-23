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

## Footprint

Log: `%USERPROFILE%\EverydayAI\gate\gate-YYYY-MM-DD.jsonl`, about 0.6 KB per call (estimate), kept 365 days, hash-chained. Secrets are masked and the command is cut at 400 characters. Each line also holds the working folder, the call number, a hash of the exact action and the kinds of approval it needs. Answers: `answers-YYYY-MM-DD.jsonl`, about 0.4 KB per event (estimate), 365 days, hash-chained, with no command, file name or result in it. Package dates: `package-dates.json`, at most 2,000 entries.

**Tamper check.** Each line in both logs carries a value made from the line before it, and `chain-heads.json` remembers where each file ends. A line that was edited, removed or added by hand, a cut-off end and a deleted day file show up: the `agent_gate_hooks` check warns (last 14 days), and the AI Evidence Report says it and then does not use the answers. Lines from before the chain started are not counted as a problem.

The gate reads what the agent asks for. It is one layer beside your antivirus and the other Shield checks, not a sandbox.
