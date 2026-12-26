"""Log lines on their way to the Live Log tab.

Any thread may log, but only the window's own thread may touch the window. So the handler only puts a line in a queue, and the window fetches the
lines a few times a second. The handler never calls Tk: `after` from another thread waits for the window's thread, and when that thread is
itself waiting to log a line, both wait for ever.

No Tk import. When the queue is full, further lines are left out of the tab; the log file has them all.
"""
from __future__ import annotations

import logging
import queue

QUEUE_LINES = 5000


class QueueLogHandler(logging.Handler):
    def __init__(self, size: int = QUEUE_LINES):
        super().__init__()
        self._lines: queue.Queue = queue.Queue(size)

    def emit(self, record):
        try:
            self._lines.put_nowait((self.format(record), record.levelname))
        except queue.Full:
            pass
        except Exception:
            self.handleError(record)

    def fetch(self, limit: int = 500) -> list:
        """[(text, level)], oldest first; at most `limit`, so a burst cannot hold the window up."""
        out = []
        while len(out) < limit:
            try:
                out.append(self._lines.get_nowait())
            except queue.Empty:
                break
        return out
