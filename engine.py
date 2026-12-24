"""
EverydayAI-Shield - Core Engine
Handles check registration, scheduling, logging, and result aggregation.
"""

import json
import logging
import os
import importlib.util
import time
import threading
from collections import Counter
from datetime import datetime
from pathlib import Path
from dataclasses import dataclass, field, replace
from typing import Optional

import app_log
import check_trust
import config_layers
import finding
import last_state
import process_utils
from check_runner import CheckRunner, limit_for, slowest

# ─── Data Models ──────────────────────────────────────────────────────────────

@dataclass
class CheckResult:
    check_id: str
    status: str          # "PASS", "WARN", "WARN-RISK", "FAIL", "ERROR", "SKIP"
    severity: str        # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    message: str
    details: list = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    remediation: str = ""
    findings: list = field(default_factory=list)   # the same findings as data (finding.py); filled after the check has run
    seconds: float = 0.0                           # how long the check took


# ─── Logger Setup ─────────────────────────────────────────────────────────────

def setup_logger(log_dir: Path, retention_days: int = 30, debug: bool = False) -> logging.Logger:
    return app_log.setup(log_dir, retention_days, debug)


def not_seen(result, missed):
    """A PASS says "I looked and it is fine". When a check could not look at everything, that is not known, so PASS becomes WARN and says what was
    not seen. Other results keep their status; the lines are added."""
    if not missed or result.status == "SKIP":
        return result
    lines = [f"Not looked at: {m}" for m in missed]
    if result.status != "PASS":
        return replace(result, details=list(result.details or []) + lines)
    more = f" (and {len(missed) - 1} more)" if len(missed) > 1 else ""
    return replace(result, status="WARN", message=f"Not fully checked: {missed[0]}{more}", details=lines + [f"The rest: {result.message}"] + list(result.details or []),
                   remediation=NOT_SEEN_HELP)


NOT_SEEN_HELP = ("Press Scan Now. A busy PC, for example just after it started, can make Windows answer too late, and then the next scan is complete. "
                 "If this stays, the line above says what could not be looked at.")


# ─── Check Registry ───────────────────────────────────────────────────────────

class CheckRegistry:
    """Finds the check files in the checks/ directory and loads the ones that may run (check_trust.py)."""

    def __init__(self, checks_dir: Path, config: dict, logger: logging.Logger, trust=None):
        self.checks_dir = checks_dir
        self.config = config
        self.logger = logger
        self._checks = {}
        self._blocked = {}                  # check_id -> check_trust.Checked, for files that were not loaded
        self._trust = trust or check_trust.CheckTrust(checks_dir)
        self._runner = CheckRunner()
        self._said = {}                     # check_id -> (status, message) of its last line in the log
        self._load_checks()

    def _load_checks(self):
        for item in self._trust.scan():
            check_id, module_name, py_file = item.check_id, Path(item.name).stem, self.checks_dir / item.name
            if item.state not in check_trust.MAY_RUN:
                self._blocked[check_id] = item
                self.logger.warning(f"Check file not loaded ({item.state}): {item.name}")
                continue
            try:
                spec = importlib.util.spec_from_file_location(module_name, py_file)
                module = importlib.util.module_from_spec(spec)
                exec(compile(item.raw, str(py_file), "exec", dont_inherit=True), module.__dict__)       # the bytes that were checked, not a second read or a cached copy
                if hasattr(module, "run"):
                    self._checks[check_id] = module
                    self.logger.debug(f"Loaded check: {check_id}")
                else:
                    self.logger.warning(f"Check {module_name} has no run() function - skipped")
            except Exception as e:
                self.logger.error(f"Failed to load check {module_name}: {e}")

    def reload(self):
        """Hot-reload all checks (call after adding a new check file)."""
        self._checks.clear()
        self._blocked.clear()
        self._load_checks()

    def run_all(self, on_result=None) -> list[CheckResult]:
        """Every check once. A check file with RUN_LAST = True (a slow one) runs after the others. `on_result(results so far, number of checks)` is
        called after each check, so a window can show what is known already."""
        results = []
        enabled_checks = self.config.get("checks", {})
        total = len(self._checks) + len(self._blocked)

        for check_id, module in sorted(self._checks.items(), key=lambda item: bool(getattr(item[1], "RUN_LAST", False))):
            if results and on_result:
                on_result(list(results), total)
            check_cfg = enabled_checks.get(check_id, {})
            if not check_cfg.get("enabled", True):
                results.append(CheckResult(
                    check_id=check_id,
                    status="SKIP",
                    severity=check_cfg.get("severity", "LOW"),
                    message="Check disabled in config"
                ))
                continue

            self.logger.debug(f"Running check: {check_id}")
            result = self._run(check_id, module, check_cfg)
            results.append(result)
            self._say(result)

        for check_id in self._blocked:
            result = self._not_loaded(check_id)
            results.append(result)
            self._say(result)
        return results

    def _say(self, result):
        """A line in the log when a check says something else than the time before. The same answer again is only there with --debug."""
        said = getattr(self, "_said", None)
        if said is None:
            said = self._said = {}
        before, said[result.check_id] = said.get(result.check_id), (result.status, result.message)
        new = before != (result.status, result.message)
        status = result.status if before is None or before[0] == result.status else f"{before[0]} -> {result.status}"
        (self.logger.info if new else self.logger.debug)(f"[{status}] {result.check_id}: {result.message}")
        for d in result.details or []:
            (self.logger.info if new and result.status not in ("PASS", "SKIP") else self.logger.debug)(f"  └─ {d}")

    def _not_loaded(self, check_id) -> CheckResult:
        status, message, details, remediation = check_trust.explain(self._blocked[check_id])
        result = CheckResult(check_id, status, "HIGH", message, details, remediation=remediation)
        finding.attach(result)
        return result

    def run_one(self, check_id: str) -> Optional[CheckResult]:
        module = self._checks.get(check_id)
        if check_id in self._blocked:
            return self._not_loaded(check_id)
        if not module:
            return None
        return self._run(check_id, module, self.config.get("checks", {}).get(check_id, {}))

    def _run(self, check_id, module, check_cfg) -> CheckResult:
        """One check, inside its time limit. Always gives a CheckResult: a crash, a time-out or a wrong answer becomes an ERROR result."""
        limit = limit_for(check_cfg, module)
        missed = []

        def look():
            nonlocal missed
            missed = process_utils.start_looking()
            return module.run(self.config)
        outcome = self._runner.run(check_id, look, limit)
        if outcome.state == "done" and isinstance(getattr(outcome.value, "status", None), str):
            result = not_seen(outcome.value, missed)
            result.seconds = outcome.seconds
            try:
                if not finding.attach(result):
                    self.logger.warning(f"Check {check_id}: its finding objects did not match its text; the text was used")
            except Exception as e:                  # an extra view of the result must never cost the result itself
                result.findings = []
                self.logger.error(f"Check {check_id}: findings could not be read as data: {type(e).__name__}")
            return result
        message = {"done": "Check crashed: it did not return a result",
                   "crashed": f"Check crashed: {outcome.error}",
                   "timeout": f"Check did not finish within {limit:.0f} seconds; the other checks carried on",
                   "busy": "Check is still running from an earlier scan; it was not started again"}[outcome.state]
        self.logger.error(f"Check {check_id}: {message}")
        return CheckResult(check_id=check_id, status="ERROR", severity=check_cfg.get("severity", "MEDIUM"), message=message,
                           seconds=outcome.seconds)

    @property
    def check_ids(self) -> list[str]:
        return list(self._checks.keys())


PROGRESS_SECONDS = 2.0       # the window is redrawn at most this often during the first scan


# ─── Scan Engine ──────────────────────────────────────────────────────────────

class ScanEngine:
    """Runs checks on a timer, maintains last results, fires callbacks."""

    def __init__(self, registry: CheckRegistry, config: dict, logger: logging.Logger):
        self.registry = registry
        self.config = config
        self.logger = logger
        self.interval = config.get("scan_interval_seconds", 60)
        self.last_results: list[CheckResult] = []
        self.last_scan_time: Optional[str] = None
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._callbacks = []  # fn(results) called after each scan
        self._progress = []   # fn(results so far, number of checks) called during the first scan
        self._progress_at = 0.0
        self._scan_lock = threading.Lock()  # one scan at a time
        self._again = False
        self.history = None  # optional history.History; set by the app and the service

    def add_callback(self, fn):
        self._callbacks.append(fn)

    def add_progress(self, fn):
        """fn(results so far, number of checks) is called every few seconds while the first scan runs. Later scans replace a full list, so they need none."""
        self._progress.append(fn)

    def _on_result(self, results, total):
        now = time.monotonic()
        if now - self._progress_at < PROGRESS_SECONDS:
            return
        self._progress_at = now
        for fn in self._progress:
            try:
                fn(results, total)
            except Exception as e:                  # showing progress must never stop a scan
                self.logger.error(f"Scan progress error: {e}")

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True, name="ScanThread")
        self._thread.start()
        self.logger.info(f"Scan engine started (interval: {self.interval}s)")

    def stop(self):
        self._running = False
        self.logger.info("Scan engine stopped")

    def run_now(self, changed: bool = False):
        """Trigger an immediate scan (non-blocking). `changed`: the owner just changed something, so a scan that is running now does not count: another one follows."""
        if changed:
            self._again = True
        t = threading.Thread(target=self._scan, daemon=True)
        t.start()

    def _loop(self):
        while self._running:
            self._scan()
            time.sleep(self.interval)

    def _scan(self):
        # The timer loop, the startup run_now() and a manual 'Scan now' can all arrive at once.
        # Only one scan runs at a time; a request that arrives during a scan is skipped.
        if not self._scan_lock.acquire(blocking=False):
            self.logger.info("Scan already in progress - " + ("another one follows" if self._again else "skipped"))
            return
        self._again = False
        try:
            self.logger.debug("─── Scan started ───────────────────────────────")
            first = self._progress and not self.last_results
            results = self.registry.run_all(on_result=self._on_result) if first else self.registry.run_all()
            self.last_results = results
            self.last_scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            if self.history:
                try:
                    for change, times in Counter(self.history.record(results)).items():
                        self.logger.info(f"Findings history: {change}" + (f", {times} times" if times > 1 else ""))
                except OSError as e:
                    self.logger.error(f"Findings history not saved: {e}")

            fails = [r for r in results if r.status == "FAIL"]
            warns = [r for r in results if r.status == "WARN"]
            risks = [r for r in results if r.status == "WARN-RISK"]
            self.logger.info(f"Scan complete: {len(results)} checks | {len(fails)} FAIL | "
                             f"{len(risks)} WARN-RISK | {len(warns)} WARN" + (f" | slowest: {slow}" if (slow := slowest(results)) else ""))

            for cb in self._callbacks:
                try:
                    cb(results)
                except Exception as e:
                    self.logger.error(f"Scan callback error: {e}")
        finally:
            self._scan_lock.release()
        if self._again:                      # something was changed while this scan ran: its cards may be out of date
            self._scan()

    @property
    def overall_status(self) -> str:
        return last_state.overall(self.last_results)


# ─── Config Loader ────────────────────────────────────────────────────────────

def load_config(config_path: Path) -> dict:
    """config.json with this PC's config.local.json laid over it (see config_layers.py)."""
    return config_layers.load(config_path)

def save_config(config: dict, config_path: Path):
    """Save & Apply: values owned by config.local.json go there, never into the tracked config.json."""
    config_layers.save(config, config_path)
