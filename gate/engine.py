"""Judges one tool call: allow, ask or deny, with reasons. It reads the call and the rules, and touches nothing else."""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .commands import MAX_TEXT, packages_in

ORDER = ("allow", "ask", "deny")
SHELLS = ("Bash", "PowerShell", "Monitor")
RULES = Path(__file__).with_name("rules.toml")


@dataclass
class Verdict:
    decision: str = "allow"
    reasons: list = field(default_factory=list)         # [(rule id, text)]
    notes: list = field(default_factory=list)           # things that could not be judged

    def add(self, decision, rule_id, text):
        self.reasons.append((rule_id, text))
        self.decision = max(self.decision, decision, key=ORDER.index)


def load_rules(path=RULES) -> dict:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    for r in data["rule"]:
        if r["verdict"] not in ("ask", "deny") or r["field"] not in ("command", "path", "both"):
            raise ValueError(f"rule {r['id']}: bad verdict or field")
        r["rx"] = re.compile(r["pattern"], re.I)
    return data


def texts(tool_input) -> dict:
    """The command and the file path of a call. Any other tool's text values count as command text, so MCP shells are seen too."""
    values = tool_input if isinstance(tool_input, dict) else {}
    path = next((values[k] for k in ("file_path", "path", "notebook_path") if isinstance(values.get(k), str)), "")
    command = values.get("command")
    if not isinstance(command, str):
        command = "\n".join(v for k, v in values.items() if isinstance(v, str) and k in ("script", "cmd", "code", "arguments"))
    return {"command": command[:MAX_TEXT], "path": path[:2000]}


def judge(tool_name, tool_input, rules, look=None) -> Verdict:
    """`look` is AgeLookup.look, or None when asking the registry is not allowed."""
    verdict, text = Verdict(), texts(tool_input)
    shell = tool_name in SHELLS or (str(tool_name).startswith("mcp__") and bool(text["command"]))
    for r in rules["rule"]:
        if "*" not in r["tools"] and tool_name not in r["tools"] and not (shell and "Bash" in r["tools"]):
            continue
        fields = ("command", "path") if r["field"] == "both" else (r["field"],)
        if any(r["rx"].search(text[f]) for f in fields):
            verdict.add(r["verdict"], r["id"], r["title"])
    if shell:
        for p in packages_in(text["command"]):
            _judge_package(p, rules["settings"], look, verdict)
    return verdict


def _judge_package(p, settings, look, verdict):
    label = p.name + (f"@{p.version}" if p.version else "")
    if p.registry == "url":
        verdict.add("ask", "G03", f"Package comes from a web or git address, not a registry: {label}")
        return
    if p.runs and not p.exact:
        verdict.add("ask", "G01", f"Runs a package without a fixed version: {label}")
    if look is None:
        verdict.notes.append(f"age of {label} not checked: looking it up is not allowed")
        return
    got = look(p)
    if got.get("problem") == "missing":
        verdict.add("deny", "G03", f"The registry has no such package or version: {label}")
    elif got.get("problem"):
        verdict.notes.append(f"age of {label} unknown: {got['problem']}")
    elif got["age_days"] < settings["min_version_age_days"]:
        verdict.add("deny", "G02", f"{p.name} {got['version']} was published {max(got['age_days'], 0):.1f} days ago (minimum {settings['min_version_age_days']})")
    elif got["package_age_days"] < settings["min_package_age_days"]:
        verdict.add("ask", "G02", f"{p.name} is a new package, first published {got['package_age_days']:.0f} days ago (minimum {settings['min_package_age_days']})")
