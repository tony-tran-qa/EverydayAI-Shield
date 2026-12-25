"""Which AI actions needed the owner's approval, and which of them carry a valid one?

An AI tool puts the number of the approval in its command, as a comment:   # approval A-0007
The command is in the activity log, so the number ties the action to the row in the approvals log. A number alone proves nothing: the row
must exist, say yes, cover this kind of action, and be valid at that moment.
"""
from __future__ import annotations

import hashlib
import re
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import approvals
from gate import kinds as labels

RULES = Path(__file__).with_name("needs.toml")
SAME_ACTION = timedelta(seconds=10)         # the program start, the script text and the system monitor each log one action
TOPICS = ("security", "privacy")
STRENGTHS = ("signed", "confirmed", "seen", "reported")
_START = r"(?:^|[;&|({]\s*|\n\s*)"
_TAG = re.compile(r"(?m)#[ \t]*approval[ \t]+((?:A-\d{4,}[ ,]*)+)")
_NUMBER = re.compile(r"A-\d{4,}")
_ADDED = re.compile(r"[ \t]*#[ \t]*(?:who:|approval[ \t]+A-\d{4,}).*|[ \t]*")          # a comment line about who gave the command or which approval it has, or an empty one
_TEMP = re.compile(r"""\$\{?env:te?mp\b|gettemppath\(\)|\btempfile\.(?:mkdtemp|gettempdir|temporarydirectory)\(|\benviron(?:\.get\(|\[)[ \t]*["']te?mp["']""")
_SET = re.compile(r"(\$)(\w+)[ \t]*=(?!=)[ \t]*([^\n;]+)")
_SET_PYTHON = re.compile(r"(?m)(?:^|;)([ \t]*)([a-z_]\w*)[ \t]*=(?!=)[ \t]*([^\n;]+)")
_WITH = re.compile(r"\bwith[ \t]+([^\n;]+?)[ \t]+as[ \t]+(\w+)[ \t]*:")
_REMOVE = re.compile(r"\bremove-item\b[^\n;|]*")
_RMTREE = re.compile(r"\bshutil\.rmtree\([^\n;]*")
_PLAIN = re.compile(r"""["']?[\w -]*["']?""")
# Anything that can lead out of the temporary folder: a drive, one folder up, a path that starts at the root, a home folder, another variable of Windows, a second item in a list.
_ELSEWHERE = re.compile(r"""[a-z]:[\\/]|\.\.|\bhome\b|\.parents?\b|\$\{?env:(?!te?mp\b)|(?<![\w.)}\]"'\\/])[\\/](?![ \t])|(?<!\+)(?<!\+ )["'][\\/]""")
_LIST = re.compile(r",[ \t]*[^\d\s]")
_IN_QUOTES = re.compile(r""""[^"\n]*"|'[^'\n]*'""")
_MODULES = {"os", "path", "str", "tempfile", "uuid", "pathlib", "true", "false", "none"}


def load_needs(path=RULES) -> list:
    """[(id, title, [patterns], skip deletes in the temporary folder)]"""
    def build(patterns):
        return [re.compile(p.replace("{start}", _START), re.M) for p in patterns]
    with open(path, "rb") as fh:
        return [(n["id"], n["title"], build(n["any"]), bool(n.get("skip_temp"))) for n in tomllib.load(fh)["need"]]


def _uses(value: str, shell: bool) -> set:
    """The names of the variables in a piece of a command. PowerShell: $name anywhere. Python: a name outside quotes that is not called."""
    value = _TEMP.sub(" ", value)
    if shell:
        return set(re.findall(r"\$\{?(\w+)", value)) - {"env", "true", "false", "null", "pid"}
    return set(re.findall(r"(?<![\w.])([a-z_]\w*)(?![\w(]|[ \t]*=)", _IN_QUOTES.sub(" ", value))) - _MODULES


def _temp_names(text: str) -> tuple:
    """-> (variables that are never anything but the temporary folder or something in it, variables that only hold a plain word or number)"""
    values: dict = {}
    for sign, name, value in [*_SET.findall(text), *_SET_PYTHON.findall(text), *(("", n, v) for v, n in _WITH.findall(text))]:
        values.setdefault(name, []).append((value.strip(), sign == "$"))
    plain = {n for n, all_values in values.items() if all(_PLAIN.fullmatch(v) and re.search(r"""["'\d]""", v) for v, _s in all_values)}
    temp: set = set()

    def inside(value, shell):
        uses = _uses(value, shell)
        return bool(_TEMP.search(value) or uses & temp) and uses <= temp | plain and not _ELSEWHERE.search(value) and not (shell and _LIST.search(value))
    while more := {n for n, all_values in values.items() if n not in temp and all(inside(v, s) for v, s in all_values)}:
        temp |= more
    return temp, plain


def without_temp_deletes(text: str) -> str:
    """The command without each delete (Remove-Item, shutil.rmtree) whose every target is in the temporary folder. A variable counts as temporary only when it is
    never set to anything else. When in doubt the delete stays, so it counts."""
    temp, plain = _temp_names(text)

    def judge(m):
        rest = _TEMP.sub("", m[0])
        names = re.findall(r"\$\{?(\w+)", rest)
        safe = (rest != m[0] or names) and all(n in temp or n in ("true", "false") for n in names) and not re.search(r"[a-z]:[\\/]|\.\.|,", rest)
        return "" if safe else m[0]

    def judge_python(m):
        target = re.split(r",[ \t]*(?:ignore_errors|onexc|onerror)\b", m[0].partition("(")[2])[0]
        uses = _uses(target, False)
        return "" if (uses & temp or _TEMP.search(target)) and uses <= temp | plain and not _ELSEWHERE.search(target) else m[0]
    return _RMTREE.sub(judge_python, _REMOVE.sub(judge, text))


def needs_of(command: str, needs) -> list:
    text = command.lower()
    trimmed = without_temp_deletes(text)
    return [i for i, _t, patterns, skip_temp in needs if any(p.search(trimmed if skip_temp else text) for p in patterns)]


PREAMBLE = "$OutputEncoding = [System.Text.Encoding]::UTF8; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "       # the Windows tools put this in front of every command; Windows logs both


def exact(command: str) -> str:
    """The SHA-256 of a command, every character of it. Three things may differ: the kind of line ends, the PREAMBLE of the Windows tools, and the lines at its very beginning that say who gave it and which approval it has.
    Further down such a line can be more than a comment (inside <# #>, or in a text that is written to a file), and so can one with an unusual character in it."""
    lines = str(command).removeprefix(PREAMBLE).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while lines and _ADDED.fullmatch(lines[0]) and lines[0].replace("\t", " ").isprintable():
        lines.pop(0)
    return hashlib.sha256("\n".join(lines).strip("\n\t ").encode("utf-8", "surrogatepass")).hexdigest()


def tags_of(command: str) -> list:
    return sorted({n for m in _TAG.finditer(command) for n in _NUMBER.findall(m[1])})


@dataclass
class Action:
    when: datetime
    sha: str
    needs: list
    tags: list
    day: str
    state: str = ""                      # "" when approved, else why not
    strength: str = ""                   # already set when a program saw the owner's answer
    untagged: str = "no approval number"
    exact: frozenset = frozenset()       # exact(...) of each text that was logged for it
    by: tuple = ()                       # the approvals that it rests on


@dataclass
class Collector:
    """Keeps only when, what kind, and which numbers. Never the command."""
    needs: list = field(default_factory=load_needs)
    signed_ahead: object = None                          # (command, when) -> True for what the owner signed ahead for a chat (chat_permits.py)
    actions: list = field(default_factory=list)
    rules: list = field(default_factory=labels.load)
    kinds: Counter = field(default_factory=Counter)      # what the actions did, by label
    topics: dict = field(default_factory=dict)           # day -> Counter of security and privacy
    _last: dict = field(default_factory=dict)

    def see(self, row, day: str):
        key = row.command_sha1 or row.command
        last, self._last[key] = self._last.get(key), row.ts
        if last is not None and row.ts - last <= SAME_ACTION:
            return
        self.count(labels.kinds_of("PowerShell", {"command": row.command}, self.rules), day)
        kinds = needs_of(row.command, self.needs)
        if kinds:
            tags = tags_of(row.command)
            ahead = self.signed_ahead is not None and not tags and not row.truncated and self.signed_ahead(row.command, row.ts)
            self.actions.append(Action(row.ts, key, kinds, tags, day, strength="signed" if ahead else "", exact=frozenset({exact(row.command)})))

    def count(self, found, day: str):
        self.kinds.update(found)
        self.topics.setdefault(day, Counter()).update(k for k in found if k in TOPICS)


def _time(text):
    try:
        return datetime.fromisoformat(text).astimezone()
    except (TypeError, ValueError):
        return None


def _why_not(row, action, used) -> str:
    """'' when this approval covers the action's time and count."""
    given, ends = _time(row.get("ts")), _time(row.get("expires"))
    if row.get("decision") != "approved":
        return "the answer was no"
    if given is None or action.when < given:
        return "given after the action"
    if ends is None or action.when > ends:
        return "expired"
    if row.get("command") and row["command"] not in action.exact:
        return "not the command that you were shown"
    if row.get("uses") and used >= row["uses"]:
        return "used up"
    return ""


def resolve(actions, rows, signed=None, before=None):
    """Fill in state and strength of every action, from the rows of an intact approvals log. `signed`: {number: "signed" or "changed"} (signed_approvals.states).
    `before`: {number: how often it was used before these actions}."""
    signed = signed or {}
    given = {r["id"]: r for r in reversed(rows) if r.get("lasts") == "limited" and r.get("id")}       # the first row with a number is the approval
    ended = {r["id"]: _time(r.get("ts")) for r in reversed(rows) if r.get("lasts") == "limited" and r.get("decision") == "revoked"}
    checked, used = approvals.reviews(rows), Counter(before or {})
    for action in sorted(actions, key=lambda a: a.when):
        if action.strength:
            continue
        good, problems = {}, []
        for tag in action.tags:
            row = given.get(tag)
            if row is None:
                problems.append("unknown number")
                continue
            why = _why_not(row, action, used[tag])
            if not why and tag in ended and (ended[tag] is None or action.when >= ended[tag]):
                why = "taken back"
            if not why and checked.get(tag) == "disputed":
                why = "you disputed it"
            if not why and signed.get(tag) == "changed":
                why = "changed after you signed it"
            if why:
                problems.append(why)
            else:
                good[tag] = row
        covered = {k: [t for t, r in good.items() if k in (r.get("covers") or ())] for k in action.needs}
        missing = [k for k, tags in covered.items() if not tags]
        if missing:
            action.state = problems[0] if problems else "does not cover this" if action.tags else action.untagged
            continue
        first = {tags[0] for tags in covered.values()}
        action.by = tuple(sorted(first))
        used.update(first)
        found = ("signed" if signed.get(t) == "signed" else "confirmed" if checked.get(t) == "confirmed" else "seen" if good[t].get("strength") == "seen" else "reported" for t in first)
        ranks = [STRENGTHS.index(s) if s in STRENGTHS else len(STRENGTHS) - 1 for s in found]
        action.state, action.strength = "", STRENGTHS[max(ranks)]                      # as strong as the weakest approval it rests on
