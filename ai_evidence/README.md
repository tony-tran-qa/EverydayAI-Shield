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
| 2. What did AI do in this project? | The AI Activity log kept by EverydayAI-Handler, and the agent gate's log |
| 3. Who approved it? | The approvals log (`approvals.py`) |
| 7. Can the records be trusted, and how far back do they go? | The hash chain over the AI Activity log and the approvals log |

Questions 4 (what left the PC), 5 (what AI may touch), 6 (libraries AI added) and 8 (AI data stored here) are planned.

**Results.** *Shown*: every source was there and readable. *Partly shown*: something is missing, and the answer says what. *Not shown*: there is no usable record.
No result says that anything complies with a law or standard.

**How a record is tied to the project.** Its command or parent must name the project folder in full, or the folder's name as a whole word (names under 6 letters need the full path).

**Privacy.** The page can be shown to someone else, so it holds counts, names, versions and dates. It leaves out command text, server arguments and keys, full folder paths, and the
questions behind an approval. The scope written in an approval is shown. Read the page before you share it.

**Fingerprints.** The last chain value of each day file is listed. Keep a copy of the page somewhere else: if a finished day's log is changed later, its value no longer matches.

| File | Role |
|---|---|
| `model.py` | Answer, period, and how a text is matched to the project |
| `inventory.py`, `activity.py`, `trust.py` | Questions 1, 2, and 3 and 7 |
| `report.py`, `page.css` | The page (no script, nothing loaded from the internet) and the JSON file |
| `__main__.py` | The command |
