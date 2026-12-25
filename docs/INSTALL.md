# Installing EverydayAI-Shield on a PC

For Windows 10 (version 1809 or newer) and Windows 11. You need Python 3.11 or newer; setup tells you how to get it when it is missing.

1. Download the ZIP file. Right-click it, **Properties**, tick **Unblock**, OK. Then right-click it again, **Extract All**, to a folder of your own, for example `C:\EverydayAI-Shield`.
2. Double-click `setup.bat`. (`setup.bat check` in a command window only looks and changes nothing.)
3. Start Shield with the shortcut on the desktop, or with `start_shield.bat`.

## What setup does

| Step | What happens | When it does not work |
|---|---|---|
| Look at this PC | Windows, Python, the folder, free space, whole download, Smart App Control, PowerShell, network, and whether Shield runs already | **STOP** says what to do first. **NOTE** says what will be different |
| Python folder | `.venv` in Shield's folder, so your other Python programs are not touched | Setup ends, and says why |
| Packages | `pystray`, `Pillow`, `pywin32`, only ready-made ones | A note. Shield works, without the icon next to the clock |
| Try the window | Loads every part that the window needs | Setup ends, and says why |
| Shortcut | On your desktop, also when OneDrive holds it | A note. Use `start_shield.bat` |
| First scan | Every check once, with its time | A note. Each check that could not run is named |

Starting it again is safe: what is there already stays.

## When something goes wrong

Everything is in `%LOCALAPPDATA%\EverydayAI-Shield\setup`, also when Shield's own folder is locked:

- `setup_start.log`: the part before Python. It is there also when no Python was found.
- `setup_<time>.log`: every step, with the whole text of an error.
- `setup_<time>.json`: **the report.** Send this one when you need help. It has the facts about the PC, how long each step and each check took, and what failed. Your user name, the name of the PC and your folder are replaced, and it does not say what the checks found. Look into it before you send it: it is plain text.

Nothing is sent by itself. The last ten times are kept.

An error later on, before Shield's window is there, opens a box, and the whole text is in `logs\start_error.log`.

## What is different on some PCs

- **Windows in another language:** Shield reads the answers of Windows by their form. What it cannot read, the card calls "Not fully checked"; it is never shown as fine.
- **Smart App Control or a company PC:** Windows may hold back packages or limit PowerShell. Setup says so before it installs.
- **Settings of your own** (folders with your projects, tasks you allow) go into `config.local.json`; `config.local.example.json` shows how.
- **Nmap** is optional and does not start by itself.

## Taking it away

Quit Shield (right-click its icon next to the clock), then delete the shortcut, the Shield folder and `%LOCALAPPDATA%\EverydayAI-Shield`. When you used the Windows service: `python everydayai-shield_service.py remove` first.
