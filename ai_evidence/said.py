"""What an AI tool says about its own command: who gave it, and why. One line, best as the first of the command (a long one is stored cut short):

    # who: My chat | why: runs the tests

The line is the AI tool's own word and proves nothing by itself. It is worth something because Windows logs the command with the line in it, in a log the AI tool does not write:
said and seen is a known command, seen and not said is one to look at. Work in a vendor's cloud is only said: no log on this PC can see it.
"""
from __future__ import annotations

import re

WHO_MAX = 40
_LINE = re.compile(r"#[ \t]*who:[ \t]*([^|\r\n]*[^|\s])[ \t]*\|[ \t]*why:[ \t]*(\S[^\r\n]*)")


def who(command: str) -> str:
    """The name in the line, or '' when the command does not say who and why. The reason itself is never kept: it can hold private data."""
    found = _LINE.search(command)
    return found[1][:WHO_MAX].strip() if found else ""


def why(command: str) -> str:
    """The reason in the line, for the owner's own eyes and at this moment only (a question in Shield). It is not for a log or a report."""
    found = _LINE.search(command)
    return found[2][:300].strip() if found else ""
