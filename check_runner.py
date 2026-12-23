"""Runs one check with a time limit, so a check that hangs cannot hold up the others.

Python cannot stop a running thread. When the limit is reached the scan moves on and the late check is left to finish by itself; it is not
started again until it has ended, so copies never pile up. Its late answer is dropped.

The limit counts awake seconds: it is counted in short waits, so a laptop that sleeps in the middle of a scan does not use it up.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass

DEFAULT_LIMIT = 180.0       # above every single command time-out used by the checks
MIN_LIMIT = 5.0
SLICE = 1.0


@dataclass
class Outcome:
    state: str              # "done", "crashed", "timeout" or "busy" (still running from an earlier scan)
    value: object = None
    error: str = ""
    seconds: float = 0.0


def limit_for(check_cfg, module=None) -> float:
    """Setting time_limit_seconds, else the check's own TIME_LIMIT_SECONDS, else the default. A value that is not a number is ignored."""
    for value in ((check_cfg or {}).get("time_limit_seconds"), getattr(module, "TIME_LIMIT_SECONDS", None)):
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
            return max(MIN_LIMIT, float(value))
    return DEFAULT_LIMIT


class CheckRunner:
    def __init__(self, wait_slice=SLICE, clock=time.perf_counter):
        self._slice, self._clock = wait_slice, clock
        self._late: dict = {}               # check id -> thread that went over its limit

    def run(self, check_id, fn, limit) -> Outcome:
        late = self._late.get(check_id)
        if late is not None:
            if late.is_alive():
                return Outcome("busy")
            del self._late[check_id]
        box, done = {}, threading.Event()

        def work():
            try:
                box["value"] = fn()
            except BaseException as exc:    # a check may not take the scan down, whatever it raises
                box["error"] = str(exc)
            finally:
                done.set()

        started = self._clock()
        thread = threading.Thread(target=work, daemon=True, name=f"check-{check_id}")
        thread.start()
        waited = 0.0
        while not done.wait(self._slice):
            waited += self._slice
            if waited >= limit:
                self._late[check_id] = thread
                return Outcome("timeout", seconds=self._clock() - started)
        seconds = self._clock() - started
        return Outcome("crashed", error=box["error"], seconds=seconds) if "error" in box else Outcome("done", box.get("value"), seconds=seconds)


def slowest(results, count=3) -> str:
    """'suspicious_processes 11.2s, localhost_port_scan 5.0s' for the log; '' when nothing took a tenth of a second."""
    timed = sorted((r for r in results if getattr(r, "seconds", 0) >= 0.1), key=lambda r: -r.seconds)[:count]
    return ", ".join(f"{r.check_id} {r.seconds:.1f}s" for r in timed)
