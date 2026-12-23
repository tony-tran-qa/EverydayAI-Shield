"""Dashboard view: how the scan results are grouped by status and which groups are shown. Pure logic, no Tk, so it is tested without a display.

The convention follows security consoles (a vulnerability list, a SIEM alert queue): worst first, one group per status with a count, the quiet
groups (PASS, SKIP) folded so attention goes to what needs action, and a filter that can narrow the list or show everything again.

  * Groups are ordered FAIL, ERROR, WARN-RISK, WARN, PASS, SKIP (an unknown status goes last, alphabetically). Inside a group the highest
    severity comes first, then the check name, so the order does not change from scan to scan.
  * The filter is "Show All" (every group), "Needs attention" (everything except PASS and SKIP) or one status. A filter never hides a group
    silently: the drop-down lists every status with its count, and the summary line always counts all results.
  * A folded group keeps its header and count. Which groups are folded is a personal setting (`dashboard_view.collapsed`, saved in the git-ignored
    config.local.json); the default folds PASS and SKIP. Choosing one status in the filter shows that group open. The filter itself is NOT saved:
    every start shows "Show All", so the dashboard never opens with something filtered out.
"""
from __future__ import annotations

from dataclasses import dataclass, field

STATUS_ORDER = ("FAIL", "ERROR", "WARN-RISK", "WARN", "PASS", "SKIP")
QUIET = ("PASS", "SKIP")                       # the groups that need no action
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

FILTER_ALL = "Show All"
FILTER_ATTENTION = "Needs attention"
DEFAULT_COLLAPSED = ("PASS", "SKIP")
SETTING_KEY = "dashboard_view"


@dataclass
class Group:
    status: str
    items: list = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.items)


def _status_rank(status: str) -> tuple:
    try:
        return (STATUS_ORDER.index(status), "")
    except ValueError:
        return (len(STATUS_ORDER), str(status))


def _severity_rank(severity) -> int:
    try:
        return SEVERITY_ORDER.index(str(severity).upper())
    except ValueError:
        return len(SEVERITY_ORDER)


def group(results) -> list:
    """Results -> groups in display order. Every known status is NOT forced to exist: only statuses that have results get a group."""
    by_status: dict = {}
    for r in results or []:
        by_status.setdefault(str(getattr(r, "status", "")), []).append(r)
    groups = []
    for status in sorted(by_status, key=_status_rank):
        items = sorted(by_status[status], key=lambda r: (_severity_rank(getattr(r, "severity", "")), str(getattr(r, "check_id", ""))))
        groups.append(Group(status, items))
    return groups


def counts(groups) -> dict:
    """Status -> count for every known status (0 when none) plus any unknown status that occurs."""
    out = {s: 0 for s in STATUS_ORDER}
    for g in groups:
        out[g.status] = g.count
    return out


def filter_values(groups) -> list:
    """The values of the drop-down, in order: Show All, Needs attention, then every status (also those with 0 results)."""
    extra = [g.status for g in groups if g.status not in STATUS_ORDER]
    return [FILTER_ALL, FILTER_ATTENTION, *STATUS_ORDER, *extra]


def filter_labels(groups) -> dict:
    """Value -> menu text with the count, for example 'WARN (5)'."""
    c = counts(groups)
    total = sum(c.values())
    attention = sum(n for s, n in c.items() if s not in QUIET)
    labels = {FILTER_ALL: f"{FILTER_ALL} ({total})", FILTER_ATTENTION: f"{FILTER_ATTENTION} ({attention})"}
    for value in filter_values(groups)[2:]:
        labels[value] = f"{value} ({c[value]})"
    return labels


def valid_filter(value, groups) -> str:
    return value if value in filter_values(groups) else FILTER_ALL


def normalize_collapsed(value) -> list:
    """A saved list of folded statuses -> a clean list. Anything that is not a list of text falls back to the default."""
    if not isinstance(value, (list, tuple)):
        return list(DEFAULT_COLLAPSED)
    seen = []
    for item in value:
        if isinstance(item, str) and item and item not in seen:
            seen.append(item)
    return seen[:20]


def read_collapsed(config) -> list:
    own = (config or {}).get(SETTING_KEY) if isinstance(config, dict) else None
    if not isinstance(own, dict) or "collapsed" not in own:
        return list(DEFAULT_COLLAPSED)
    return normalize_collapsed(own["collapsed"])


def with_collapsed(local: dict, collapsed) -> dict:
    """A copy of the local settings layer with the folded list set. Other keys, also unknown ones, are kept as they are."""
    out = dict(local)
    own = out.get(SETTING_KEY)
    out[SETTING_KEY] = {**(own if isinstance(own, dict) else {}), "collapsed": normalize_collapsed(list(collapsed))}
    return out


def save_collapsed_local(config_path, collapsed, *, read_json=None, write_json=None) -> tuple:
    """Save the folded list in config.local.json (git-ignored, personal), never in the tracked config.json.
    Returns (True, "") or (False, reason). A local file that cannot be read is left alone, like config_layers does."""
    import config_layers as cl
    read_json = read_json or cl.read_json
    write_json = write_json or cl.write_json_atomic
    path = cl.local_path_for(config_path)
    local: dict = {}
    if path.is_file():
        try:
            local = read_json(path)
        except (OSError, ValueError) as exc:
            return False, f"{path.name} could not be read ({type(exc).__name__}); left as it is"
        if not isinstance(local, dict):
            return False, f"{path.name} is not a JSON object; left as it is"
    try:
        write_json(path, with_collapsed(local, collapsed))
    except OSError as exc:
        return False, f"{path.name} could not be written ({type(exc).__name__})"
    return True, ""


def toggled(collapsed, status: str) -> list:
    """The folded list after the group `status` is clicked."""
    current = list(normalize_collapsed(collapsed))
    if status in current:
        current.remove(status)
    else:
        current.append(status)
    return current


def visible(groups, selected: str, collapsed) -> list:
    """What to draw: a list of (group, expanded). One status chosen shows only that group, open."""
    folded = set(collapsed or [])
    if selected == FILTER_ALL:
        return [(g, g.status not in folded) for g in groups]
    if selected == FILTER_ATTENTION:
        return [(g, g.status not in folded) for g in groups if g.status not in QUIET]
    return [(g, True) for g in groups if g.status == selected]


def empty_text(selected: str) -> str:
    """The line shown when the chosen filter has nothing in it."""
    if selected == FILTER_ATTENTION:
        return "Nothing needs attention."
    if selected == FILTER_ALL:
        return "No scan results yet."
    return f"No checks with status {selected}."


def summary(groups) -> str:
    """One line for the bar: '21 checks: 1 WARN-RISK, 5 WARN, 15 PASS'."""
    total = sum(g.count for g in groups)
    if not total:
        return "No results yet"
    parts = ", ".join(f"{g.count} {g.status}" for g in groups)
    word = "check" if total == 1 else "checks"
    return f"{total} {word}: {parts}"
