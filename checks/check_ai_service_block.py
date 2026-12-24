"""
Check: ai_service_block
Are the AI services you do not use really cut off from the network? You choose them in the Configure tab, inside this check's row; Shield adds
Windows Firewall rules, and entries in the lists of blocked sites of Chrome and Edge, after you said yes and gave administrator rights. This check compares
what Windows has with your choice.

WARN - a service is set to be blocked and a rule is missing, switched off or changed; its program has moved after an update; its rules are still
       there although you do not want it blocked any more; it is running although you blocked it; or Windows Firewall does not use its rules
       (switched off, or another product has taken over).
PASS - every service you chose is blocked (or not installed).
SKIP - you chose none.

Read-only: this check changes no rule. Only the Configure tab does (ai_block.py), and only rules named "EverydayAI-Shield block: ..." and Shield's own numbered entries.

Settings (config.json -> checks -> ai_service_block): enabled, severity (MEDIUM), block (["ollama"]; the names are the ids in ai_services.toml),
max_cache_age_seconds (900, for the question whether Windows Firewall is in use).
"""
from __future__ import annotations

import csv
import json
import time

import ai_block
from engine import CheckResult
from process_utils import run_hidden

CHECK_ID = "ai_service_block"
DEFAULTS = {"severity": "MEDIUM", "max_cache_age_seconds": 900}
ASK = ("$p = New-Object -ComObject HNetCfg.FwProducts; $o = New-Object -ComObject HNetCfg.FwPolicy2; $taken = @(); "
       "for ($i = 0; $i -lt $p.Count; $i++) { $taken += @($p.Item($i).RuleCategories) }; "
       "$on = @(1, 2, 4 | Where-Object { ($o.CurrentProfileTypes -band $_) -and -not $o.FirewallEnabled($_) }).Count -eq 0; "
       "ConvertTo-Json -Compress @{ taken = @($taken); on = $on; state = [int]$o.LocalPolicyModifyState }")
FIREWALL_CATEGORY = 2                    # NET_FW_RULE_CATEGORY_FIREWALL
BY_POLICY = 1                            # NET_FW_MODIFY_STATE_GP_OVERRIDE
REMEDIATION = ("Open the Configure tab, find ai_service_block and press Apply beside the service, or untick Block. To stop a service that is running, quit it from "
               "its tray icon and switch it off in Windows Settings, Apps, Startup.")

_firewall: dict = {"at": None, "problem": ""}


def firewall_problem(max_age: float) -> str:
    """'' when Windows Firewall uses its rules, otherwise why not."""
    if _firewall["at"] is not None and time.monotonic() - _firewall["at"] < max_age:
        return _firewall["problem"]
    try:
        out = run_hidden(["powershell", "-NoProfile", "-NonInteractive", "-Command", ASK], capture_output=True, text=True, timeout=30)
        said = json.loads(out.stdout)
        if FIREWALL_CATEGORY in said["taken"]:
            problem = "Another security product has taken over from Windows Firewall, so these rules are not used. Block the service in that product"
        elif not said["on"]:
            problem = "Windows Firewall is switched off for the network you are on, so these rules are not used"
        elif said["state"] == BY_POLICY:
            problem = "A group policy decides the firewall rules of this PC, so these rules are not used"
        else:
            problem = ""
    except (OSError, ValueError, KeyError, TypeError, *_timeouts()):
        return "Windows could not be asked whether it uses its firewall rules"
    _firewall.update(at=time.monotonic(), problem=problem)
    return problem


def _timeouts() -> tuple:
    from subprocess import TimeoutExpired
    return (TimeoutExpired,)


def running() -> set:
    """Names of the programs that run now, in small letters. Empty when Windows does not say."""
    try:
        out = run_hidden(["tasklist", "/NH", "/FO", "CSV"], capture_output=True, text=True, timeout=30)
    except (OSError, *_timeouts()):
        return set()
    return {row[0].lower() for row in csv.reader((out.stdout or "").splitlines()) if row}


def run(config: dict) -> CheckResult:
    cfg = {**DEFAULTS, **config.get("checks", {}).get(CHECK_ID, {})}
    severity = cfg["severity"]
    try:
        looks = ai_block.look_all(config)
    except (ImportError, OSError, ValueError, KeyError, TypeError) as exc:
        return CheckResult(CHECK_ID, "ERROR", severity, f"The firewall rules or the list of services could not be read ({type(exc).__name__})")
    known = {one.service.id for one in looks}
    unknown = [i for i in ai_block.wanted(config) if i not in known]
    mine = [one for one in looks if one.state != "off"]
    if not mine and not unknown:
        return CheckResult(CHECK_ID, "SKIP", severity, "You have not chosen an AI service to block")
    problems = [f"{i} is not in ai_services.toml, so it cannot be blocked" for i in unknown]
    blocked = [one for one in mine if one.state == "blocked"]
    for one in mine:
        if one.state == "apply":
            problems.append(f"{one.service.name} is set to be blocked, but {len(one.add) + len(one.pages_add) or len(one.remove)} rule(s) or site(s) are not right")
        elif one.state == "remove":
            problems.append(f"{one.service.name} is not to be blocked any more, but {len(one.remove) + len(one.pages_remove)} rule(s) or site(s) are still there")
    if any(one.programs for one in blocked):
        problem = firewall_problem(float(cfg["max_cache_age_seconds"]))
        if problem:
            problems.append(problem)
    if blocked:
        alive = running()
        problems += [f"{one.service.name} is running although you blocked it" for one in blocked if alive & {p.lower() for p in one.service.processes}]
    notes = [f"{one.service.name}: {ai_block.STATUS[one.state]}" for one in mine] + [f"rule: {one.service.name}, {rule}" for one in blocked
                                                                                     for rule in [*(ai_block.rules_for(one.service, one.programs) if one.programs else ()), *ai_block.pages_for(one.service)]]
    if problems:
        return CheckResult(CHECK_ID, "WARN", severity, f"{len(problems)} problem(s) with the AI services you want blocked", [f"[~] {p}" for p in problems] + notes,
                           remediation=REMEDIATION)
    return CheckResult(CHECK_ID, "PASS", severity, f"Blocked: {', '.join(o.service.name for o in blocked)}" if blocked
                       else "The AI services you want blocked are not installed", notes)
