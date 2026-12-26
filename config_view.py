"""Configure tab view: the checks grouped by severity, a "Show:" filter, a search text and folded groups. Pure logic, no Tk.

Same design as the Dashboard (dashboard_view.py): worst first, one group per severity with a count, a filter that never hides a group silently,
folded groups and the last filter remembered in the git-ignored config.local.json (section `config_view`). What differs:

  * Groups are CRITICAL, HIGH, MEDIUM, LOW (an unknown severity goes last). Inside a group the checks are sorted by name.
  * The filter is "Show All", "Enabled", "Disabled" or one severity. The search text (name or description, any case) narrows what the filter
    shows; it is not saved.
  * Nothing is folded by default: this page is for changing settings, so every switch is visible until you fold a group.
  * "Enabled" is read from the switches on screen, not from the file, so the counts follow a click at once.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from dashboard_view import FILTER_ALL, SEVERITY_ORDER

SETTING_KEY = "config_view"
FILTER_ENABLED = "Enabled"
FILTER_DISABLED = "Disabled"
DEFAULT_COLLAPSED = ()
MAX_QUERY = 60
ALSO_FOUND_BY = {"download_guard": "defender scan of downloads eshield on-demand"}      # words of a switch inside the row


@dataclass
class Entry:
    check_id: str
    severity: str
    description: str


@dataclass
class Group:
    severity: str
    items: list = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.items)


def _rank(severity: str) -> tuple:
    try:
        return (SEVERITY_ORDER.index(severity), "")
    except ValueError:
        return (len(SEVERITY_ORDER), severity)


def entries_from(checks) -> list:
    """config["checks"] -> entries. Anything that is not a dictionary of dictionaries gives no entries; a missing severity counts as MEDIUM."""
    out = []
    if not isinstance(checks, dict):
        return out
    for check_id, cfg in checks.items():
        cfg = cfg if isinstance(cfg, dict) else {}
        severity = str(cfg.get("severity", "MEDIUM")).upper()
        out.append(Entry(str(check_id), severity, str(cfg.get("description", ""))))
    return out


def group(entries) -> list:
    by_sev: dict = {}
    for e in entries or []:
        by_sev.setdefault(e.severity, []).append(e)
    return [Group(s, sorted(by_sev[s], key=lambda e: e.check_id)) for s in sorted(by_sev, key=_rank)]


def counts(groups, enabled: dict) -> dict:
    """{"total", "enabled", "disabled"} over every entry; `enabled` maps check_id -> bool (a missing id counts as enabled)."""
    total = sum(g.count for g in groups)
    on = sum(1 for g in groups for e in g.items if enabled.get(e.check_id, True))
    return {"total": total, "enabled": on, "disabled": total - on}


def filter_values(groups) -> list:
    extra = [g.severity for g in groups if g.severity not in SEVERITY_ORDER]
    return [FILTER_ALL, FILTER_ENABLED, FILTER_DISABLED, *SEVERITY_ORDER, *extra]


def filter_labels(groups, enabled: dict) -> dict:
    c = counts(groups, enabled)
    labels = {FILTER_ALL: f"{FILTER_ALL} ({c['total']})", FILTER_ENABLED: f"{FILTER_ENABLED} ({c['enabled']})",
              FILTER_DISABLED: f"{FILTER_DISABLED} ({c['disabled']})"}
    by_sev = {g.severity: g.count for g in groups}
    for value in filter_values(groups)[3:]:
        labels[value] = f"{value} ({by_sev.get(value, 0)})"
    return labels


def valid_filter(value, groups) -> str:
    return value if value in filter_values(groups) else FILTER_ALL


def clean_query(text) -> str:
    return " ".join(str(text or "").split())[:MAX_QUERY]


def matches(entry: Entry, enabled: dict, selected: str, query: str) -> bool:
    on = enabled.get(entry.check_id, True)
    if selected == FILTER_ENABLED and not on:
        return False
    if selected == FILTER_DISABLED and on:
        return False
    if selected not in (FILTER_ALL, FILTER_ENABLED, FILTER_DISABLED) and entry.severity != selected:
        return False                                  # one severity was chosen
    q = clean_query(query).lower()
    if q:
        hay = f"{entry.check_id} {entry.description} {ALSO_FOUND_BY.get(entry.check_id, '')}".lower()
        return all(word in hay for word in q.split())
    return True


def forced_open(selected: str, query: str) -> bool:
    """True while a search is typed or one severity is chosen: every group shown is open and its header is not a fold button."""
    return bool(clean_query(query)) or selected in SEVERITY_ORDER


def visible(groups, enabled: dict, selected: str, query: str, collapsed) -> list:
    """What to draw: a list of (group with only the matching checks, expanded). A group with no match is left out. A group is drawn open
    while the search text is not empty or one severity is chosen, so a match is never hidden inside a folded group."""
    folded = set(collapsed or [])
    forced = forced_open(selected, query)
    out = []
    for g in groups:
        items = [e for e in g.items if matches(e, enabled, selected, query)]
        if items:
            out.append((Group(g.severity, items), forced or g.severity not in folded))
    return out


def shown_count(shown) -> int:
    return sum(g.count for g, _open in shown)


def empty_text(selected: str, query: str) -> str:
    q = clean_query(query)
    if q:
        return f"No checks match \"{q}\"."
    if selected == FILTER_ENABLED:
        return "No check is enabled."
    if selected == FILTER_DISABLED:
        return "No check is disabled."
    if selected == FILTER_ALL:
        return "No checks are configured."
    return f"No checks with severity {selected}."


def summary(groups, enabled: dict, shown=None, selected: str = FILTER_ALL, query: str = "") -> str:
    """'21 checks, 19 enabled' (short, so it fits the bar at the smallest window; the severity counts are in the group headers and the
    drop-down). With a filter or a search active it adds '  |  showing 5'."""
    c = counts(groups, enabled)
    if not c["total"]:
        return "No checks configured"
    word = "check" if c["total"] == 1 else "checks"
    line = f"{c['total']} {word}, {c['enabled']} enabled"
    if shown is not None and (selected != FILTER_ALL or clean_query(query)):
        line += f"  |  showing {shown_count(shown)}"
    return line


def group_note(g: Group, enabled: dict) -> str:
    """The muted text after a group's badge: '4 checks, 3 enabled'."""
    word = "check" if g.count == 1 else "checks"
    on = sum(1 for e in g.items if enabled.get(e.check_id, True))
    return f"{g.count} {word}, {on} enabled"


def tint(color: str, background: str, amount: float = 0.2) -> str:
    """A colour mixed into a background: the dark tinted fill of a severity badge. Both are '#rrggbb'."""
    def parts(c):
        c = c.lstrip("#")
        return [int(c[i:i + 2], 16) for i in (0, 2, 4)]
    a, b = parts(color), parts(background)
    mixed = [round(b[i] + (a[i] - b[i]) * amount) for i in range(3)]
    return "#" + "".join(f"{max(0, min(255, v)):02x}" for v in mixed)
