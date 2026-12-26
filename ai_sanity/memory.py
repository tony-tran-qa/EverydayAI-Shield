"""What was compared before: a text that did not change is not compared with the same pattern again.

Most rows of the day files are the same from one run to the next, and comparing them takes nearly all the time of a run. Whether a text matches a
pattern depends on nothing but the two, so the answer stays right for as long as the program runs. Nothing is written to a disk, and the text itself
is not kept: only its length and Python's hash of it, which is mixed with a number that is new and secret in every process.

What was not asked for during a whole run is forgotten, so the memory never holds more than the rows of the last two runs.
"""
from __future__ import annotations

MAX_PATTERNS = 1000                    # one signature has one or two; more than this means that something makes new ones all the time


class Memory:
    def __init__(self):
        self._numbers: dict = {}       # pattern -> its place in the two numbers below
        self._now: dict = {}           # text -> (which patterns it was compared with, which of them matched), as bits
        self._before: dict = {}

    def new_run(self) -> None:
        self._before, self._now = self._now, {}

    def answer(self, pattern, text: str, compare) -> bool:
        """compare(text), or what it said the last time. `pattern` stands for the pattern: the same one only when it is written the same."""
        number = self._numbers.get(pattern)
        if number is None:
            if len(self._numbers) >= MAX_PATTERNS:
                return compare(text)
            number = self._numbers.setdefault(pattern, len(self._numbers))
        key, bit = (len(text), hash(text)), 1 << number
        seen, matched = self._now.get(key) or self._before.get(key) or (0, 0)
        if not seen & bit:
            seen, matched = seen | bit, matched | (bit if compare(text) else 0)
        self._now[key] = (seen, matched)
        return bool(matched & bit)

    def __len__(self) -> int:
        return len(self._now.keys() | self._before.keys())


SHARED = Memory()
