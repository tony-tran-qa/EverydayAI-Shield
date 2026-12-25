"""Work that takes a moment, done beside the window: on another thread, with the answer handed back on the window's own one. So the window stays alive, and the other thread never touches it."""
from __future__ import annotations

import threading

EVERY = 200                              # milliseconds between two looks whether it is ready


def beside(root, work, done):
    """done(result, None), or done(None, the exception)."""
    box: dict = {}

    def run():
        try:
            box["result"] = work()
        except Exception as exc:                                  # handed to `done`, which says it to the owner
            box["problem"] = exc
        box["ready"] = True

    def wait():
        if box.get("ready"):
            done(box.get("result"), box.get("problem"))
        else:
            root.after(EVERY, wait)
    threading.Thread(target=run, args=(), daemon=True).start()
    root.after(EVERY, wait)
