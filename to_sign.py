"""Everything that waits for your signature, and everything that you signed and that still counts, from every check, in one form. The window is sign_window.py; there is no window code here.

A check takes part with these functions, so a new one gets the list, the window and the single PIN without any code of its own for them:

    SIGNS = "What a chat may do"               the heading over its lines
    sign_choices(config) -> [(key, text)]      what waits now; the text is all that the owner has to read before he signs, and its first line is the title
    part(config, keys) -> Part or [Part]       what exactly is signed for these (own_signature/lines.py). BookError when one is not as it was shown any more
    signed(config, keys, line) -> [text]       what has to be done after it; texts for the owner
    waiting() -> int                           how many waited at the last scan. It asks nobody

and, only when it has them:

    confirms(key) -> bool                      True when a signature only confirms what is so already. Such a line is ticked from the start; one that allows something new is not
    refuse(config, key) -> text                the owner says no, and is not asked about the same again
    in_force(config) -> [(key, text)]          what he signed and can take back
    take_back(config, key) -> text             that needs no PIN: less is allowed afterwards
"""
from __future__ import annotations

from dataclasses import dataclass

from own_signature.book import Book, BookError

NEEDED = ("SIGNS", "sign_choices", "part", "signed", "waiting")
NO_KEY = " Make it on the card Own Signature first."


@dataclass(frozen=True)
class Line:
    source: str                          # the id of the check
    group: str                           # its heading
    key: str
    text: str
    ticked: bool = False
    can_refuse: bool = False

    @property
    def title(self) -> str:
        return self.text.partition("\n")[0]


def sources(modules: dict, config: dict) -> dict:
    """{check id: module} of the checks that have something to sign and are switched on."""
    checks = config.get("checks", {})
    return {i: m for i, m in modules.items() if all(hasattr(m, name) for name in NEEDED) and (checks.get(i) or {}).get("enabled", True)}


def count(modules: dict, config: dict) -> int:
    return sum(m.waiting() for m in sources(modules, config).values())


def collect(modules: dict, config: dict, first: str = "") -> tuple:
    """-> ([Line] that wait, [Line] that count and can be taken back, [what could not be asked]). `first`: this check stands at the top. It can take some seconds, so it is not for the window's thread."""
    waits, counts, wrong = [], [], []
    for i, m in sorted(sources(modules, config).items(), key=lambda x: x[0] != first):
        try:
            confirms = getattr(m, "confirms", lambda key: False)
            waits += [Line(i, m.SIGNS, key, text, bool(confirms(key)), hasattr(m, "refuse")) for key, text in m.sign_choices(config)]
            counts += [Line(i, m.SIGNS, key, text) for key, text in (m.in_force(config) if hasattr(m, "in_force") else ())]
        except Exception as exc:                                  # one check must not hide the others; the window says it
            wrong.append(f"{m.SIGNS}: it could not be told what waits here ({exc if isinstance(exc, BookError) else type(exc).__name__})")
    return waits, counts, wrong


def do(book: Book, jobs: list, config: dict) -> tuple:
    """One PIN for all of it. `jobs`: [(part, signed, keys)]. -> (was it signed, [texts for the owner])"""
    try:
        parts = []
        for part, _signed, keys in jobs:
            some = part(config, keys)
            parts += some if isinstance(some, list) else [some]
        line, _seconds = book.sign_together(parts)
    except (OSError, ValueError, BookError) as exc:
        text = f"{exc}." if isinstance(exc, BookError) else f"Nothing was signed ({type(exc).__name__})."
        return False, [text + (NO_KEY if "no key yet" in text else "")]
    out = [f"{line.number}: {p.text}" + ("" if p.text.endswith(".") else ".") for p in line.parts]
    for _part, signed, keys in jobs:
        try:
            out += signed(config, keys, line)
        except Exception as exc:                                  # it is signed and counts; what comes after it did not work
            out.append(f"It is signed, but something after it did not work: {exc if isinstance(exc, BookError) else type(exc).__name__}. Scan again and look at the card.")
    return True, out


def sign(modules: dict, config: dict, lines: list, book: Book | None = None) -> tuple:
    """Sign exactly these lines. -> (was it signed, [texts for the owner])"""
    if not lines:
        return False, ["Nothing was ticked, so nothing was signed."]
    keys: dict = {}
    for one in lines:
        keys.setdefault(one.source, []).append(one.key)
    return do(book or Book(), [(modules[i].part, modules[i].signed, k) for i, k in keys.items()], config)


def decide(modules: dict, config: dict, line: Line, what: str) -> tuple:
    """`what`: "refuse" or "take_back". -> (did it work, text for the owner)"""
    try:
        return True, getattr(modules[line.source], what)(config, line.key)
    except (OSError, BookError) as exc:
        return False, f"It did not work: {exc if isinstance(exc, BookError) else type(exc).__name__}."
