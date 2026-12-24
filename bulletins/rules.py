"""A check that came from a bulletin, as data: what to look for on this PC and how to close it. No program code, so a new one is ready in minutes.

A weakness from an official list that was compared with this PC, and a check that the owner wrote, are on at once: there is nothing to ask. The owner can leave one out. The file is %USERPROFILE%\\EverydayAI\\bulletins\\rules.json.
"""
from __future__ import annotations

import glob
import json
import os
import re
import socket
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import versions

KINDS = ("windows", "program", "python", "npm", "file", "port", "setting")
STATES = ("draft", "on", "left out")
TEXT_MAX = 2000
MISSING = ("wrong", "right", "unknown")
SETTING = re.compile(r"HK(LM|CU)\\[^|]*[^|\\]\|[^|\\]+")


class RuleError(Exception):
    """A rule or the file of rules cannot be used; the text is for the owner."""


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str
    name: str                                  # the program or package, the file (with * and %NAMES%), the port number, or the setting: HKLM\key|value
    title: str
    close: str                                 # what to do about it
    ranges: tuple = ()                         # ({"from", "below", "upto"}, ...)
    versions: tuple = ()
    good: tuple = ()                           # a setting: the values that are right
    missing: str = "wrong"                     # a setting that is not there is: wrong, right, or unknown
    urgent: bool = False                       # used in attacks, or malicious: a hit is a FAIL
    ids: tuple = ()                            # the numbers of the weaknesses
    links: tuple = ()
    source: str = ""
    found: str = ""
    state: str = "draft"
    reason: str = ""

    @property
    def what(self):
        return self.kind, self.name, json.dumps(self.ranges, sort_keys=True), tuple(self.versions), tuple(self.good), self.missing, self.urgent


def default_folder(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("USERPROFILE") or env.get("HOME") or ".") / "EverydayAI" / "bulletins"


def make(**fields) -> Rule:
    """A Rule from outside text, or RuleError."""
    try:
        rule = Rule(**{k: tuple(v) if isinstance(v, list) else v for k, v in fields.items()})
    except TypeError:
        raise RuleError("it has a field that is not known or lacks one") from None
    texts = (rule.id, rule.name, rule.title, rule.close, rule.source, rule.found, rule.reason, *rule.ids, *rule.links, *rule.versions, *rule.good)
    if not all(isinstance(t, str) and len(t) <= TEXT_MAX for t in texts) or not (rule.id and rule.name and rule.title and rule.close):
        raise RuleError("a text is missing or too long")
    if rule.kind not in KINDS or rule.state not in STATES or not isinstance(rule.urgent, bool):
        raise RuleError("its kind or state is not known")
    if not all(isinstance(r, dict) and set(r) <= {"from", "below", "upto"} and all(isinstance(v, str) and (not v or versions.key(v)) for v in r.values()) and any(r.values())
               for r in rule.ranges):
        raise RuleError("its versions cannot be compared")
    if rule.kind == "port" and not (rule.name.isdigit() and 0 < int(rule.name) < 65536):
        raise RuleError("a port is a number from 1 to 65535")
    if rule.kind in ("windows", "program") and not rule.ranges and not rule.versions:
        raise RuleError("it needs a version")
    if (rule.kind == "setting") != bool(rule.good) or rule.missing not in MISSING or (rule.kind == "setting" and not SETTING.fullmatch(rule.name)):
        raise RuleError("a setting is written HKLM\\path of the key|name of the value, with the values that are right")
    if any(not link.startswith("https://") for link in rule.links):
        raise RuleError("a link must start with https://")
    return rule


class Store:
    def __init__(self, folder=None):
        self.path = (Path(folder) if folder else default_folder()) / "rules.json"

    def load(self) -> list:
        """Every rule. A missing file is an empty list; one that cannot be read, or holds a wrong rule, raises RuleError: nothing is guessed and nothing is lost."""
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            raise RuleError(f"rules.json cannot be read ({type(exc).__name__})") from None
        if not isinstance(data, dict) or not isinstance(data.get("rules"), list) or not all(isinstance(r, dict) for r in data["rules"]):
            raise RuleError("rules.json is not a list of rules")
        found = [make(**r) for r in data["rules"]]
        if len({r.id for r in found}) != len(found):
            raise RuleError("rules.json holds a rule twice")
        return found

    def save(self, rules) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name("rules.json.tmp")
            tmp.write_text(json.dumps({"version": 1, "rules": [asdict(r) for r in rules]}, indent=1, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as exc:
            raise RuleError(f"rules.json cannot be written ({type(exc).__name__})") from None


def merge(old, drafts) -> list:
    """The rules after a look at the bulletins. A rule that is on stays on and follows the newest bulletin. One that was left out comes back only for a
    weakness that was not known then. `drafts` is what the look found, on or not; an old draft that is not among it goes."""
    have, new = {r.id: r for r in old}, {d.id: d for d in drafts}
    out = []
    for r in old:
        d = new.get(r.id)
        if d is None:
            if r.state != "draft" or r.source == OWN:
                out.append(r)
        elif r.state == "on" or (r.state == "left out" and set(d.ids) <= set(r.ids)):
            out.append(Rule(**{**asdict(d), "state": r.state, "reason": r.reason}) if r.state == "on" else r)
        else:
            out.append(d)
    return out + [d for d in drafts if d.id not in have]


OWN = "you"                                    # the source of a rule the owner wrote


def _port_answers(number: int) -> bool:
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(0.3)
                if s.connect_ex((address, number)) == 0:
                    return True
        except OSError:
            continue
    return False


def applies(rule: Rule, here, port=_port_answers) -> str:
    """What was found on this PC, or "" when the rule does not apply. `here` is an Inventory. OSError when that part could not be read."""
    hit = lambda version: versions.affected(version, rule.ranges, rule.versions) if rule.ranges or rule.versions else True      # noqa: E731
    if rule.kind == "windows":
        return f"Windows {here.windows.version}" if rule.name == here.windows.name and hit(here.windows.version) else ""
    if rule.kind == "program":
        return ", ".join(f"{p.name} {p.version}" for p in here.programs if same_name(rule.name, p.name) and hit(p.version))
    if rule.kind == "python":
        version = here.python.get(rule.name)
        return f"{rule.name} {version}" if version and hit(version) else ""
    if rule.kind == "npm":
        return ", ".join(f"{rule.name} {v}" for v in sorted(here.npm.get(rule.name, ())) if hit(v))
    if rule.kind == "file":
        found = glob.glob(os.path.expandvars(rule.name))
        return f"{os.path.basename(found[0])}" + (f" and {len(found) - 1} more" if len(found) > 1 else "") if found else ""
    if rule.kind == "setting":
        value = here.setting(rule.name)
        wrong = rule.missing == "wrong" if value is None else value.strip().lower() not in {g.lower() for g in rule.good}
        return f"{rule.name.rpartition('|')[2]} is {'not set' if value is None else value[:80]}" if wrong else ""
    return f"port {rule.name} is open on this PC" if port(int(rule.name)) else ""


def words(text: str) -> list:
    return re.findall(r"[a-z0-9]+", text.lower())


def same_name(wanted: str, installed: str) -> bool:
    """'7-Zip' is '7-Zip 26.01 (x64)', 'Git' is not 'GitHub Desktop': the words stand together, at the start of the installed name."""
    a, b = words(wanted), words(installed)
    return bool(a) and b[:len(a)] == a
