"""What Windows says about itself: a fixed, read-only PowerShell script that prints JSON, asked again only when the last answer is old."""
import json
import os
import time

from process_utils import run_hidden

PASSIVE_MODES = ("passive", "edr block")           # Defender modes in which another engine (or EDR) is the one that blocks


def parse(text):
    """The JSON object in what the script printed, or None (anything before the first '{' is ignored)."""
    start = (text or "").find("{")
    try:
        data = json.loads(text[start:]) if start >= 0 else None
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


class Question:
    def __init__(self, script: str):
        self.script, self.at, self.last = script, None, None

    def ask(self, timeout: float):
        """One hidden PowerShell call: the answer, or None. The text of the script is fixed; nothing from the PC goes into it."""
        env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}           # the modules of PowerShell 7 break Windows PowerShell 5.1
        try:
            return parse(run_hidden(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", self.script], capture_output=True, text=True, errors="replace", timeout=timeout, env=env).stdout)
        except Exception:
            return None

    def answer(self, cfg: dict, clock=time.monotonic):
        """The last answer while it is younger than `max_cache_age_seconds` (0: always ask). No answer is not kept."""
        now = clock()
        if self.last is None or not 0 <= now - self.at < float(cfg["max_cache_age_seconds"]):
            found = self.ask(float(cfg["query_timeout_seconds"]))
            if found is None:
                return None
            self.at, self.last = now, found
        return self.last


def defender_active(d) -> bool:
    """Defender is the engine that blocks: its antivirus and its real-time protection are on, and it is not in a passive mode."""
    if not d or "error" in d:
        return False
    mode = str(d.get("mode", "")).lower()
    return bool(d.get("antivirus")) and bool(d.get("realtime")) and not any(p in mode for p in PASSIVE_MODES)
