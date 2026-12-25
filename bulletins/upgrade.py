"""How to update what has a weakness. For programs: the winget command. For Python packages: which other packages stand in the way, which ones to try afterwards, the whole command, and the way back.

"Update cryptography to 50.0.0 or newer" is no help when msal accepts only versions below 49. What each package accepts is in its own description on this PC, so nothing is
downloaded and nothing is asked. Shield only shows the commands, it never runs them. The names and versions come partly from public lists: what does not look like one never gets into a command.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from . import versions

PROGRAM = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+()-]*")
NAME, VERSION = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*"), re.compile(r"\d[A-Za-z0-9.]*")
SHOWN = 3


def uses(distributions=None) -> dict:
    """{package: [(who needs it, that one's version, what it accepts)]} for the Python that runs Shield. ImportError when nothing here can read such a description."""
    from .inventory import python_name
    try:
        from packaging.requirements import Requirement
    except ImportError:
        from pip._vendor.packaging.requirements import Requirement
    if distributions is None:
        from importlib import metadata
        distributions = metadata.distributions()
    out: dict = {}
    for d in distributions:
        for text in d.requires or []:
            try:
                need = Requirement(text)
                if need.marker is None or need.marker.evaluate({"extra": ""}):          # not for another Python or system, and not an extra
                    out.setdefault(python_name(need.name), []).append((python_name(d.metadata["Name"]), d.version, need.specifier))
            except (ValueError, TypeError, AttributeError):
                continue
    return out


def _accepts(specifier, goal) -> bool:
    """Is there a version from `goal` on that it accepts? 99999 stands for the newest one, for a package that leaves out only this one."""
    return any(specifier.contains(v, prereleases=True) for v in (goal, "99999"))


def _few(names) -> str:
    names = sorted(set(names))
    return ", ".join(names[:SHOWN]) + (f" and {len(names) - SHOWN} more" if len(names) > SHOWN else "")


def python_command(executable=None) -> str:
    exe = Path(executable or sys.executable)
    text = str(exe.with_name("python.exe") if exe.name.lower() == "pythonw.exe" else exe)
    return f'"{text}"' if " " in text else text


def program_commands(found) -> list:
    """`found`: [(rule, what was found)]. The winget command for the installed programs that need an update; Windows' own name of the program is what winget looks for."""
    names = sorted({r.name for r, _what in found if r.kind == "program" and r.close.startswith("Update ") and PROGRAM.fullmatch(r.name)})
    if not names:
        return []
    return ["Programs that winget knows can be updated in a Command Prompt (for the others, use the program's own update): " + " & ".join(f'winget upgrade --name "{n}" --exact' for n in names)]


def advice(rules, here, executable=None) -> tuple:
    """({rule id: what to know before this update}, [the command for all of them, the way back]) for the rules about Python packages that have a fixed version."""
    todo = {}
    for r in rules:
        goal = versions.highest(x.get("below") for x in r.ranges if versions.affected(here.python.get(r.name), [x])) if r.kind == "python" and r.close.startswith("Update ") else ""
        if goal and NAME.fullmatch(r.name) and VERSION.fullmatch(goal) and VERSION.fullmatch(here.python[r.name]):
            todo[r.name] = (r.id, goal)
    if not todo:
        return {}, []
    try:
        users = here.python_uses
    except (ImportError, OSError):
        users = None
    notes, also = {}, set()
    for name, (rule_id, goal) in todo.items():
        mine, said = (users or {}).get(name, []), []
        closed = [(who, v, spec) for who, v, spec in mine if not _accepts(spec, goal)]
        if closed:
            said.append("; ".join(f"{who} {v} accepts only {name} {spec}" for who, v, spec in sorted(closed, key=lambda c: c[0])[:SHOWN]) + ": update " + ("them" if len(closed) > 1 else "it") + " in the same step.")
            also |= {who for who, _v, _s in closed if NAME.fullmatch(who) and VERSION.fullmatch(here.python.get(who, ""))}
        elif users is None:
            said.append("Which packages use it could not be read.")
        if mine and versions.key(goal)[0] != versions.key(here.python[name])[0]:
            said.append(f"This is a big step ({here.python[name]} to {goal}). Try what uses it afterwards: {_few(who for who, _v, _s in mine)}.")
        if said:
            notes[rule_id] = " ".join(said)
    python, extra = python_command(executable), sorted(also - set(todo))
    new = [f'"{n}>={goal}"' for n, (_i, goal) in sorted(todo.items())] + extra
    old = [f"{n}=={here.python[n]}" for n in sorted([*todo, *extra])]
    return notes, [f"The Python packages in one step, in a Command Prompt: {python} -m pip install --upgrade {' '.join(new)}", f"If something stops working, back to the versions of now: {python} -m pip install {' '.join(old)}"]
