"""Dashboard view: how the scan results are grouped by status and which groups are shown. Pure logic, no Tk, so it is tested without a display.

The convention follows security consoles (a vulnerability list, a SIEM alert queue): worst first, one group per status with a count, the quiet
groups (PASS, SKIP) folded so attention goes to what needs action, and a filter that can narrow the list or show everything again.

  * Groups are ordered FAIL, ERROR, WARN-RISK, WARN, PASS, SKIP (an unknown status goes last, alphabetically). Inside a group the highest
    severity comes first, then the check name, so the order does not change from scan to scan.
  * The filter is "Show All" (every group), "Needs attention" (everything except PASS and SKIP) or one status. A filter never hides a group
    silently: the drop-down lists every status with its count, and the summary line always counts all results.
  * A folded group keeps its header and count. Which groups are folded and the last filter are personal settings (`dashboard_view.collapsed` and
    `dashboard_view.filter`, saved in the git-ignored config.local.json); the default folds PASS and SKIP and shows everything. Choosing one status
    in the filter shows that group open. Because a remembered filter can hide rows, the count line says so whenever one is active
    ("filter: WARN, 2 shown"), and a saved filter that no longer exists falls back to "Show All".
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


DETAIL_LINES = 15          # detail lines a card shows at once; the rest is one click away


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


def normalize_collapsed(value, default=DEFAULT_COLLAPSED) -> list:
    """A saved list of folded groups -> a clean list. Anything that is not a list of text falls back to the default."""
    if not isinstance(value, (list, tuple)):
        return list(default)
    seen = []
    for item in value:
        if isinstance(item, str) and item and item not in seen:
            seen.append(item)
    return seen[:20]


def read_collapsed(config, key: str = SETTING_KEY, default=DEFAULT_COLLAPSED) -> list:
    own = (config or {}).get(key) if isinstance(config, dict) else None
    if not isinstance(own, dict) or "collapsed" not in own:
        return list(default)
    return normalize_collapsed(own["collapsed"], default)


def read_filter(config, key: str = SETTING_KEY) -> str:
    """The saved filter text, or "Show All" when there is none or it is not text. Whether it still exists is decided by valid_filter()."""
    own = (config or {}).get(key) if isinstance(config, dict) else None
    value = own.get("filter") if isinstance(own, dict) else None
    return value if isinstance(value, str) and value.strip() else FILTER_ALL


def with_setting(local: dict, key: str, value, section: str = SETTING_KEY) -> dict:
    """A copy of the local settings layer with one value of a view section (dashboard_view by default) set.
    Other keys, also unknown ones, are kept as they are."""
    out = dict(local)
    own = out.get(section)
    out[section] = {**(own if isinstance(own, dict) else {}), key: value}
    return out


def with_collapsed(local: dict, collapsed, section: str = SETTING_KEY) -> dict:
    return with_setting(local, "collapsed", normalize_collapsed(list(collapsed)), section)


def save_collapsed_local(config_path, collapsed, *, section: str = SETTING_KEY, read_json=None, write_json=None) -> tuple:
    return _save_local(config_path, lambda local: with_collapsed(local, collapsed, section), read_json, write_json)


def save_filter_local(config_path, value, *, section: str = SETTING_KEY, read_json=None, write_json=None) -> tuple:
    return _save_local(config_path, lambda local: with_setting(local, "filter", str(value)[:40], section), read_json, write_json)


def _save_local(config_path, change, read_json, write_json) -> tuple:
    """Save one dashboard_view value in config.local.json (git-ignored, personal), never in the tracked config.json.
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
        write_json(path, change(local))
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


def split_details(details, limit: int = DETAIL_LINES) -> tuple:
    """(lines shown at once, lines behind the "Show all" link). One line more than the limit is shown too: a link would take as much room."""
    lines = list(details or [])
    return (lines, []) if len(lines) <= limit + 1 else (lines[:limit], lines[limit:])


def card_text(result, version_text: str = "") -> str:
    """One card as plain text for the clipboard: everything the check said, also the lines the card does not show at once."""
    parts = [f"{str(result.check_id).replace('_', ' ').title()} ({result.check_id})",
             f"Status: {result.status}   Severity: {result.severity}   Checked: {str(result.timestamp)[:19].replace('T', ' ')}" + (f"   {version_text}" if version_text else ""),
             str(result.message)]
    if result.details:
        parts += ["", "Details:", *(f"  {d}" for d in result.details)]
    if result.remediation:
        parts += ["", "Remediation:", f"  {result.remediation}"]
    return "\n".join(parts)


def summary(groups, selected: str = FILTER_ALL) -> str:
    """One line for the bar: '21 checks: 1 WARN-RISK, 5 WARN, 15 PASS'. While a filter is active it adds '  |  filter: WARN, 5 shown'."""
    total = sum(g.count for g in groups)
    if not total:
        return "No results yet"
    parts = ", ".join(f"{g.count} {g.status}" for g in groups)
    word = "check" if total == 1 else "checks"
    line = f"{total} {word}: {parts}"
    if selected != FILTER_ALL:
        shown = sum(g.count for g, _open in visible(groups, selected, ()))
        line += f"  |  filter: {selected}, {shown} shown"
    return line
