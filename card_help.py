"""What a card on the Dashboard means, in plain words, for "Show details". The texts are data (card_help.toml), one block per check. No window code.

A check without a block, or a damaged file, gives no help and no error: the card works without it.
"""
from __future__ import annotations

import tomllib
from pathlib import Path

FILE = Path(__file__).resolve().parent / "card_help.toml"
TITLE = "What this card means:"
COLOURS = (("PASS", "green"), ("WARN-RISK", "orange"), ("WARN", "yellow"), ("FAIL", "red"))      # the order on the card
KEYS = ("shows", *(key for _status, key in COLOURS), "button")
SAME_FOR_ALL = {"ERROR": "Shield could not look, so it does not know. Press Scan Now. If it stays, the text on the card says why.",
                "SKIP": "It was not checked: there is nothing to look at here, or it is not set up. The text on the card says which."}


def load(path=FILE) -> dict:
    """{check id: {"shows": text, "green": text, ...}}. Never raises: help must not stop the window."""
    try:
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {str(name): {k: str(block[k]) for k in KEYS if block.get(k)} for name, block in data.items() if isinstance(block, dict)}


def lines(helps: dict, check_id: str, status: str) -> list:
    """[(label, text, is this how the card is now)] in the order they are shown; [] when there is no help for this check."""
    block = helps.get(check_id)
    if not block:
        return []
    out = [("Looks at", block["shows"], False)] if "shows" in block else []
    out += [(name, block[key], name == status) for name, key in COLOURS if key in block]
    if status in SAME_FOR_ALL:
        out.append((status, SAME_FOR_ALL[status], True))
    return out + ([("Button", block["button"], False)] if "button" in block else [])
