"""
The one place the version number of EverydayAI-Shield is written.

Everything that shows or reports the version (the status bar, the window, a future installer, an About box, a --version option)
imports it from here, so a release changes one line.

Format: MAJOR.MINOR.PATCH.BUILD, for example 1.2.1.0. The first three numbers follow docs/CHANGELOG.md (Semantic Versioning); the
fourth counts rebuilds of the same release (it is also the form a Windows file-version resource and most installer tools expect).
Stdlib only, no side effects on import, so a packaging script can read it with:  python -c "import version; print(version.__version__)"
"""

from __future__ import annotations

APP_NAME = "EverydayAI-Shield"
AUTHOR = "Tony Tran"          # shown in the About box
__version__ = "1.2.1.0"


def version_tuple(text: str = __version__) -> tuple:
    """'1.2.0.0' -> (1, 2, 0, 0). Raises ValueError when the text is not four whole numbers."""
    parts = text.split(".")
    if len(parts) != 4 or not all(p.isdigit() for p in parts):
        raise ValueError(f"version must be MAJOR.MINOR.PATCH.BUILD, got {text!r}")
    return tuple(int(p) for p in parts)


def display() -> str:
    """The short form for the interface: 'EverydayAI-Shield v1.2.0.0'."""
    return f"{APP_NAME} v{__version__}"
