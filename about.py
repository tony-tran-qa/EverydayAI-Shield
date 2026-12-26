"""What the About box says, as plain data, so the window code only draws it and the text can be tested without a window.

The rows are (label, value). `as_text` is what the Copy button puts on the clipboard (useful in a bug report or a chat with an AI).
No Tk import, no file or network access: everything comes in as arguments.
"""
from __future__ import annotations

import build_info

TAGLINE = "AI Security Monitor Tool"
HELP = "README.md and the docs folder (in the program folder); the log is logs\\everydayai-shield.log"


def about_rows(version_module, info: dict) -> list:
    return [
        ("Product", f"{version_module.APP_NAME} - {TAGLINE}"),
        ("Version", version_module.__version__),
        ("Source version", build_info.describe(info)),
        ("Author", version_module.AUTHOR),
        ("Help", HELP),
    ]


def as_text(rows) -> str:
    return "\n".join(f"{label}: {value}" for label, value in rows)
