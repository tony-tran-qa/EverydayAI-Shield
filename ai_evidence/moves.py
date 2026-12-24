"""Question 4 (what left the PC?) and question 6 (which libraries did AI add?), from what activity.py counted. No command text is kept."""
from __future__ import annotations

from collections import Counter

from gate.commands import packages_in

from .model import NOT_SHOWN, PARTLY, SHOWN, Answer

Q4 = "What left the PC?"
Q6 = "Which libraries did AI add?"
REGISTRIES = {"npm": "npm", "pypi": "PyPI", "url": "web or git address"}
OUT, IN = "out", "in"


def see(tally, row, day: str):
    """One record of an AI tool in the project: which way it went, and the packages its command names."""
    tally.directions[row.direction] += 1
    for p in packages_in(row.command):
        key = (p.registry, "(address not shown)" if p.registry == "url" else p.name)
        known = tally.packages.setdefault(key, {"first": day, "last": day, "seen": set(), "versions": set(), "loose": False, "runs": False})
        known["first"], known["last"] = min(known["first"], day), max(known["last"], day)
        known["seen"].add(row.command_sha1 or row.command)
        known["loose"] |= not p.exact
        known["runs"] |= p.runs
        if p.exact:
            known["versions"].add(p.version)


def left_answer(tally, asked=None) -> Answer:
    pushes = sum("push" in a.needs for a in tally.work.actions)
    sends = sum("send" in a.needs for a in tally.work.actions)
    labels = tally.work.kinds
    in_claude = Counter({k: asked.kinds[k]["requests"] for k in ("upload", "cloud") if asked and k in asked.kinds})
    facts = [("Records the AI tool itself marked as leaving the PC", tally.directions[OUT]), ("Records it marked as coming in", tally.directions[IN]),
             ("Commands labelled upload or send out", labels["upload"] + in_claude["upload"]), ("Commands whose content goes to the AI in the cloud", labels["cloud"] + in_claude["cloud"]),
             ("Published to a remote repository", pushes), ("Sent data out with a command", sends)]
    limits = ["Which way a record went is the AI tool's own word. Windows' logs do not say it.", "Everything you type to an AI in the cloud, and every file it reads for you, goes to the company that runs it. That is not in these numbers.",
              "What was sent is not shown, only how often. The labels come from the command text and can be wrong."]
    if not tally.files:
        return Answer(4, Q4, NOT_SHOWN, "There are no records for this period.", limits=limits)
    if not any(v for _k, v in facts):
        return Answer(4, Q4, PARTLY, "No record in this project says that something left the PC.", facts, limits=limits)
    return Answer(4, Q4, PARTLY, f"{facts[0][1]} record(s) marked as leaving, {facts[2][1]} upload command(s) and {pushes} publication(s) in this project.", facts, limits=limits)


def libraries_answer(tally) -> Answer:
    limits = ["This is what the commands asked for. Whether it was installed, and what it brought along, is not in these records.",
              "Libraries added by editing a file (package.json, requirements.txt) are missing.",
              "No library was looked up. For known vulnerabilities run pip-audit or npm audit in the project."]
    if not tally.files:
        return Answer(6, Q6, NOT_SHOWN, "There are no records for this period.", limits=limits)
    rows = [(REGISTRIES[reg], name, ", ".join(sorted(k["versions"])) or "-", "NO" if k["loose"] else "yes", "fetched and run in one step" if k["runs"] else "installed",
             len(k["seen"]), k["first"]) for (reg, name), k in sorted(tally.packages.items(), key=lambda i: (not i[1]["loose"], i[1]["first"], i[0]))]
    if not rows:
        return Answer(6, Q6, SHOWN, "No AI command in this project asked for a library.", limits=limits)
    loose, runs = sum(r[3] == "NO" for r in rows), sum(k["runs"] for k in tally.packages.values())
    return Answer(6, Q6, SHOWN, f"AI commands asked for {len(rows)} library(ies); {loose} without a fixed version.",
                  [("Libraries asked for", len(rows)), ("Without a fixed version at least once", loose), ("Fetched and run in one step", runs)],
                  [{"title": "Libraries", "columns": ["From", "Name", "Fixed version", "Always fixed", "How", "Commands", "First asked for"], "rows": rows}], limits)
