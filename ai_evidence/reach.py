"""Question 5: what is AI allowed to touch? Read from Claude Code's settings and the list of MCP servers. Only counts and names of tools are kept:
a rule can hold a path or an address, so its text never reaches the report."""
from __future__ import annotations

from collections import Counter
from pathlib import Path

import claude_settings

from .model import NOT_SHOWN, PARTLY, SHOWN, Answer

QUESTION = "What is AI allowed to touch?"
POWERFUL = ("windows-mcp", "windows_mcp", "filesystem", "desktop-commander", "desktop_commander", "powershell", "shell", "terminal")
NO_QUESTIONS = "bypassPermissions"
MODES = {"": "asks as usual", "default": "asks as usual", "plan": "plans only", "acceptEdits": "file changes without asking", NO_QUESTIONS: "NEVER ASKS", "dontAsk": "refuses what is not allowed"}


def _rules(settings, kind) -> list:
    found = settings.get("permissions") if isinstance(settings.get("permissions"), dict) else {}
    return [r for r in found.get(kind) or [] if isinstance(r, str)] if isinstance(found.get(kind), list) else []


def is_wide(rule: str) -> bool:
    """A whole tool, or a pattern: more than one exact action."""
    return "(" not in rule or "*" in rule


class Reach:
    def __init__(self, inventory, powerful=POWERFUL, managed=claude_settings.managed):
        self.inv, self.powerful, self._managed = inventory, [str(p).lower() for p in powerful], managed

    def places(self) -> list:
        """[(place, settings)] of every settings file that is there."""
        folder = Path(self.inv.project.folder) / ".claude"
        out = [("Managed settings", s) for _label, s in self._managed() if s]
        for label, path in (("Your settings, all projects", self.inv._expand("%USERPROFILE%\\.claude\\settings.json")), ("This project, shared", folder / "settings.json"),
                            ("This project, yours", folder / "settings.local.json")):
            settings = self.inv._json(path)
            out += [(label, settings)] if settings else []
        return out

    def answer(self) -> Answer:
        before = len(self.inv.problems)
        places, servers = self.places(), self.inv.servers()
        problems = list(dict.fromkeys(self.inv.problems[before:]))
        limits = ["This is what the settings say today. What an AI tool really did is question 2.",
                  "Other AI tools (Cursor, Codex, a chat app) keep their permissions elsewhere; they are not read.",
                  "An MCP server runs with your own rights, whatever its name says.", *(p[0].upper() + p[1:] + "." for p in problems)]
        rows, tools, folders = [], Counter(), 0
        for label, settings in places:
            allow = _rules(settings, "allow")
            own = settings.get("permissions") if isinstance(settings.get("permissions"), dict) else {}
            mode = str(own.get("defaultMode") or "")
            more = own.get("additionalDirectories")
            folders += len(more) if isinstance(more, list) else 0
            tools.update(r.split("(", 1)[0][:60] for r in allow)
            rows.append((label, MODES.get(mode, mode[:30]), len(allow), sum(map(is_wide, allow)), len(_rules(settings, "ask")), len(_rules(settings, "deny"))))
        strong = [s for s in servers if s[4] == "on" and any(p in f"{s[0]} {s[2]}".lower() for p in self.powerful)]
        if not rows and not servers:
            return Answer(5, QUESTION, NOT_SHOWN, "No settings of Claude Code and no MCP servers were found.", limits=limits)
        never = [r[0] for r in rows if r[1] == MODES[NO_QUESTIONS]]
        if never:
            limits.insert(0, f"Claude Code never asks here: {', '.join(never)}. The rules below do not matter there.")
        facts = [("Claude Code: actions allowed without asking (rules)", sum(r[2] for r in rows)), ("Of these, a whole tool or a pattern", sum(r[3] for r in rows)),
                 ("Always refused (rules)", sum(r[5] for r in rows)), ("Folders opened besides the project", folders),
                 ("MCP servers switched on", sum(s[4] == "on" for s in servers)), ("Of these, able to run commands or change files", len(strong))]
        tables = [{"title": t, "columns": list(c), "rows": r} for t, c, r in (
            ("Claude Code settings", ("Where", "Permission questions", "Allowed", "Of these, wide", "Always asks", "Refused"), rows),
            ("Allowed without asking, by tool", ("Tool", "Rules"), tools.most_common(20)),
            ("MCP servers that can run commands or change files", ("Name", "Set up in"), [(s[0], s[1]) for s in strong])) if r]
        summary = f"Claude Code may do {facts[0][1]} kind(s) of action without asking, {facts[1][1]} of them wide. {len(strong)} MCP server(s) that are on can run commands or change files."
        return Answer(5, QUESTION, PARTLY if problems else SHOWN, "In some place Claude Code never asks. " + summary if never else summary, facts, tables, limits)
