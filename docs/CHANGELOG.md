# Changelog

The form follows [Keep a Changelog](https://keepachangelog.com/), the numbers follow Semantic Versioning (see `version.py`).

## [1.2.1] - 2026-12-26 (release 1.2.1.1)

First release of this repository.

- Dashboard with one card for each check: what was found, what each colour means, and what to do. Folding, a filter, Copy details, Acknowledge, and Check and accept.
- Checks for MCP servers and their packages and tools, AI coding agents and their instruction and settings files, AI sign-in files, local model servers, browser extensions, network connections, automatic starts, downloads,
  security bulletins, Python packages, and the Windows settings underneath. The table in the README lists them.
- Check files run only when they are Shield's own and unchanged, or approved by you.
- Undo for project files, copies of the settings of AI tools, and a recovery sheet for stolen sign-ins.
- `setup.bat` looks at the PC first, installs, and ends with a first scan.
