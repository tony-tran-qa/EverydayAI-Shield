"""Memory clean-up only on the window's own thread.

Python's automatic clean-up runs on whichever thread happens to allocate next. When that is a scan thread and the garbage holds old window parts
(a StringVar, a picture), their clean-up calls Tk from the wrong thread: it waits for the window, and freezes the program if the window is waiting
for that thread; for a whole Tk window it aborts the process. So the automatic clean-up is off, and the window does it every few seconds.
Only garbage that refers to itself needs this; everything else is freed at once, as always.
"""
from __future__ import annotations

import gc

SWEEP_MS = 5000


def automatic_off() -> None:
    """Call before other threads start."""
    gc.disable()


def sweep(root, every_ms: int = SWEEP_MS) -> None:
    """Clean up now and every few seconds from here on. Call once, from the window's thread."""
    gc.collect()
    root.after(every_ms, lambda: sweep(root, every_ms))
