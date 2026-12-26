"""Comparing version numbers of all kinds: 10.0.26100.7171, 2.4.1, 3.0.0-rc.1, 1.0.post2."""
from __future__ import annotations

import re
from itertools import zip_longest

BEFORE = {"a", "alpha", "b", "beta", "c", "rc", "pre", "preview", "dev", "canary", "next", "nightly", "insider", "snapshot", "m"}
END = (1, 0, "")


def key(text):
    """A list to compare with, or None when this is not a version. A missing part counts as 0, a word such as rc comes before it."""
    text = str(text or "").strip().lower().split("+")[0]
    text = re.sub(r"^v(?=\d)", "", text)
    if not re.match(r"\d", text):
        return None
    return [(1, int(p), "") if p.isdigit() else (0, 0, p) if p in BEFORE else (1, 0, p) for p in re.findall(r"\d+|[a-z]+", text)]


def compare(a, b):
    """-1, 0 or 1; None when one of them is not a version."""
    a, b = key(a), key(b)
    if a is None or b is None:
        return None
    for x, y in zip_longest(a, b, fillvalue=END):
        if x != y:
            return -1 if x < y else 1
    return 0


def affected(version, ranges, exact=()) -> bool:
    """Is this version in one of the ranges ({"from", "below", "upto"}; empty means open) or on the list? A bound that cannot be compared does not count as a hit."""
    if any(version == e or compare(version, e) == 0 for e in exact):
        return True
    for r in ranges:
        tests = [(r.get("from"), (0, 1)), (r.get("below"), (-1,)), (r.get("upto"), (-1, 0))]
        if any(bound for bound, _ok in tests) and all(compare(version, bound) in ok for bound, ok in tests if bound):
            return True
    return False


def highest(versions) -> str:
    best = ""
    for v in versions:
        if key(v) is not None and (not best or compare(v, best) == 1):
            best = v
    return best
