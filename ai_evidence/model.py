"""What a question's answer looks like, and the project and period it is about. No file access here."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import PureWindowsPath

SHOWN, PARTLY, NOT_SHOWN = "shown", "partly shown", "not shown"
NAME_MIN = 6                    # a shorter folder name ("src", "app") is matched by its full path only


@dataclass
class Answer:
    number: int
    question: str
    result: str
    summary: str
    facts: list = field(default_factory=list)       # [(label, value)]
    tables: list = field(default_factory=list)      # [{"title", "columns", "rows"}]
    limits: list = field(default_factory=list)      # what this answer does not prove


@dataclass(frozen=True)
class Period:
    first: date
    last: date

    def __post_init__(self):
        if self.first > self.last:
            raise ValueError("the period ends before it starts")

    def __contains__(self, day) -> bool:
        return self.first <= day <= self.last

    def days(self) -> list:
        return [self.first + timedelta(n) for n in range((self.last - self.first).days + 1)]


def plain(text: str) -> str:
    """Lower case with single backslashes, so C:/Work/App, c:\\\\work\\\\app and C:\\Work\\App compare equal."""
    return re.sub(r"[\\/]+", r"\\", text).lower()


def day_list(days) -> str:
    text = ", ".join(d.isoformat() for d in days[:10])
    return text + (f" and {len(days) - 10} more" if len(days) > 10 else "")


class Project:
    def __init__(self, folder):
        self.folder = str(folder).rstrip("\\/")
        self.name = PureWindowsPath(self.folder.replace("/", "\\")).name
        if not self.name:
            raise ValueError("give a project folder, not a whole drive")
        self._path = re.compile(re.escape(plain(self.folder)) + r"(?![\w-])")
        self._name = re.compile(r"(?<![\w-])" + re.escape(self.name.lower()) + r"(?![\w-])") if len(self.name) >= NAME_MIN else None

    def match(self, text: str) -> str:
        """'path' when the text names the folder in full, 'name' when it only has the folder's name, else ''."""
        text = plain(text)
        if self._path.search(text):
            return "path"
        return "name" if self._name and self._name.search(text) else ""

    def is_folder(self, other: str) -> bool:
        return plain(str(other)).rstrip("\\") == plain(self.folder)
