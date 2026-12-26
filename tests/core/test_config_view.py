"""config_view: the Configure tab's grouping by severity, the Show filter, the search and the colour helper (pure logic, no display)."""

import pytest

import config_view as cv

CHECKS = {
    "ollama_exposure": {"enabled": True, "severity": "HIGH", "description": "Detects if Ollama API is exposed beyond localhost"},
    "env_secrets": {"enabled": True, "severity": "CRITICAL", "description": "Checks for API keys in env vars"},
    "clipboard_exfil": {"enabled": False, "severity": "MEDIUM", "description": "Monitors clipboard for sensitive data"},
    "ai_binary": {"enabled": True, "severity": "high", "description": "Authenticode signature of AI tool programs"},
    "beaconing": {"enabled": False, "severity": "LOW", "description": "Unusual outbound connections"},
    "no_sev": {"enabled": True, "description": "no severity given"},
}
ENABLED = {k: v["enabled"] for k, v in CHECKS.items()}


def groups():
    return cv.group(cv.entries_from(CHECKS))


def ids(shown):
    return [[e.check_id for e in g.items] for g, _ in shown]


def test_the_setting_section_and_defaults():
    assert cv.SETTING_KEY == "config_view" and cv.DEFAULT_COLLAPSED == () and cv.MAX_QUERY == 60


def test_a_check_missing_from_the_switch_map_counts_as_enabled_in_a_filter():
    e = cv.Entry("x", "LOW", "")
    assert cv.matches(e, {}, "Enabled", "") is True and cv.matches(e, {}, "Disabled", "") is False


def test_the_search_also_takes_a_part_of_a_name_with_an_underscore():
    assert ids(shown(query="ollama_exp")) == [["ollama_exposure"]] and ids(shown(query="exposure ollama")) == [["ollama_exposure"]]


def test_visible_accepts_no_folded_list_and_summary_accepts_no_shown_list():
    assert ids(cv.visible(groups(), ENABLED, "Show All", "", None)) == ids(shown())
    assert cv.summary(groups(), ENABLED, None, "Disabled", "x") == "6 checks, 4 enabled"


# ---- entries and groups -------------------------------------------------------------------------------------------------

def test_entries_read_severity_description_and_default_to_medium():
    e = {x.check_id: x for x in cv.entries_from(CHECKS)}
    assert e["env_secrets"].severity == "CRITICAL" and e["ai_binary"].severity == "HIGH"      # case is normalised
    assert e["no_sev"].severity == "MEDIUM" and e["no_sev"].description == "no severity given"


def test_entries_from_bad_input():
    assert cv.entries_from(None) == [] and cv.entries_from([1]) == [] and cv.entries_from("x") == []
    e = cv.entries_from({"a": None, "b": 5, 7: {"severity": None}})
    assert [x.check_id for x in e] == ["a", "b", "7"] and e[2].severity == "NONE" and e[0].description == ""


def test_groups_are_worst_first_and_sorted_by_name_inside():
    g = groups()
    assert [x.severity for x in g] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    assert [e.check_id for e in g[1].items] == ["ai_binary", "ollama_exposure"]
    assert [e.check_id for e in g[2].items] == ["clipboard_exfil", "no_sev"]
    assert [x.count for x in g] == [1, 2, 2, 1]


def test_unknown_severity_goes_last_alphabetically():
    g = cv.group(cv.entries_from({"a": {"severity": "ZED"}, "b": {"severity": "LOW"}, "c": {"severity": "ALPHA"}}))
    assert [x.severity for x in g] == ["LOW", "ALPHA", "ZED"]


def test_group_of_nothing():
    assert cv.group([]) == [] and cv.group(None) == []


def test_input_is_not_changed():
    entries = cv.entries_from(CHECKS)
    before = [e.check_id for e in entries]
    cv.group(entries)
    assert [e.check_id for e in entries] == before


# ---- counts, filter values and labels -----------------------------------------------------------------------------------

def test_counts_follow_the_switches_and_a_missing_id_counts_as_enabled():
    assert cv.counts(groups(), ENABLED) == {"total": 6, "enabled": 4, "disabled": 2}
    assert cv.counts(groups(), {}) == {"total": 6, "enabled": 6, "disabled": 0}
    assert cv.counts(groups(), {**ENABLED, "env_secrets": False})["enabled"] == 3


def test_filter_values_and_labels():
    assert cv.filter_values([]) == ["Show All", "Enabled", "Disabled", "CRITICAL", "HIGH", "MEDIUM", "LOW"]
    assert cv.filter_values(cv.group(cv.entries_from({"a": {"severity": "ODD"}})))[-1] == "ODD"
    labels = cv.filter_labels(groups(), ENABLED)
    assert labels["Show All"] == "Show All (6)" and labels["Enabled"] == "Enabled (4)" and labels["Disabled"] == "Disabled (2)"
    assert labels["HIGH"] == "HIGH (2)" and labels["LOW"] == "LOW (1)"
    assert cv.filter_labels([], {})["CRITICAL"] == "CRITICAL (0)"


def test_valid_filter():
    g = groups()
    for v in cv.filter_values(g):
        assert cv.valid_filter(v, g) == v
    assert cv.valid_filter("nonsense", g) == "Show All" and cv.valid_filter(None, g) == "Show All" and cv.valid_filter("ODD", g) == "Show All"


# ---- matching, search, visible ------------------------------------------------------------------------------------------

def test_clean_query():
    assert cv.clean_query("  ollama   exposure ") == "ollama exposure"
    assert cv.clean_query(None) == "" and cv.clean_query(5) == "5"
    assert len(cv.clean_query("x" * 200)) == 60


def shown(selected="Show All", query="", enabled=ENABLED, collapsed=()):
    return cv.visible(groups(), enabled, selected, query, collapsed)


def test_show_all_lists_every_group():
    assert ids(shown()) == [["env_secrets"], ["ai_binary", "ollama_exposure"], ["clipboard_exfil", "no_sev"], ["beaconing"]]
    assert all(o for _, o in shown())


def test_enabled_and_disabled_filters():
    assert ids(shown("Enabled")) == [["env_secrets"], ["ai_binary", "ollama_exposure"], ["no_sev"]]
    assert ids(shown("Disabled")) == [["clipboard_exfil"], ["beaconing"]]


def test_one_severity_filter_shows_only_that_group():
    assert ids(shown("HIGH")) == [["ai_binary", "ollama_exposure"]]
    assert ids(shown("LOW")) == [["beaconing"]]


def test_a_filter_and_a_search_work_together():
    assert ids(shown("Enabled", "api")) == [["env_secrets"], ["ollama_exposure"]]
    assert ids(shown("Disabled", "api")) == []


def test_search_looks_in_name_and_description_in_any_case_and_needs_every_word():
    assert ids(shown(query="OLLAMA")) == [["ollama_exposure"]]
    assert ids(shown(query="ollama exposure")) == [["ollama_exposure"]]            # the underscore does not get in the way
    assert ids(shown(query="clipboard sensitive")) == [["clipboard_exfil"]]        # two words, both in the description
    assert ids(shown(query="clipboard ollama")) == []
    assert ids(shown(query="   ")) == ids(shown())                                   # blank is no search


def test_a_group_is_open_while_searching_or_when_one_severity_is_chosen_even_if_folded():
    assert shown(collapsed=["HIGH"])[1][1] is False
    assert [o for _, o in shown(query="ollama", collapsed=["HIGH"])] == [True]
    assert [o for _, o in shown("HIGH", collapsed=["HIGH"])] == [True]
    assert shown("Enabled", collapsed=["HIGH"])[1][1] is False


def test_visible_follows_a_changed_switch():
    assert ids(shown("Enabled", enabled={**ENABLED, "env_secrets": False}))[0] == ["ai_binary", "ollama_exposure"]


def test_visible_returns_new_groups_and_leaves_the_originals_alone():
    g = groups()
    out = cv.visible(g, ENABLED, "Disabled", "", ())
    assert out[0][0] is not g[2] and [x.count for x in g] == [1, 2, 2, 1]


def test_forced_open():
    assert cv.forced_open("Show All", "") is False and cv.forced_open("Enabled", "  ") is False and cv.forced_open("Disabled", "") is False
    assert cv.forced_open("HIGH", "") is True and cv.forced_open("Show All", "x") is True and cv.forced_open("ODD", "") is False


def test_shown_count():
    assert cv.shown_count(shown()) == 6 and cv.shown_count(shown("Disabled")) == 2 and cv.shown_count([]) == 0


def test_empty_text():
    assert cv.empty_text("Show All", "zzz") == 'No checks match "zzz".'
    assert cv.empty_text("Show All", "  a   b ") == 'No checks match "a b".'
    assert cv.empty_text("Enabled", "") == "No check is enabled."
    assert cv.empty_text("Disabled", "") == "No check is disabled."
    assert cv.empty_text("Show All", "") == "No checks are configured."
    assert cv.empty_text("LOW", "") == "No checks with severity LOW."


def test_summary():
    g = groups()
    assert cv.summary(g, ENABLED) == "6 checks, 4 enabled"
    assert cv.summary(g, ENABLED, shown(), "Show All", "") == cv.summary(g, ENABLED)
    assert cv.summary(g, ENABLED, shown("Disabled"), "Disabled", "") == "6 checks, 4 enabled  |  showing 2"
    assert cv.summary(g, ENABLED, shown(query="ollama"), "Show All", "ollama").endswith("  |  showing 1")
    assert cv.summary([], {}) == "No checks configured"
    one = cv.group(cv.entries_from({"a": {"severity": "LOW"}}))
    assert cv.summary(one, {"a": True}) == "1 check, 1 enabled"


def test_group_note():
    g = groups()[1]
    assert cv.group_note(g, ENABLED) == "2 checks, 2 enabled"
    assert cv.group_note(g, {**ENABLED, "ollama_exposure": False}) == "2 checks, 1 enabled"
    assert cv.group_note(groups()[0], {"env_secrets": False}) == "1 check, 0 enabled"


# ---- colours ------------------------------------------------------------------------------------------------------------

def test_tint_mixes_a_colour_into_the_background():
    assert cv.tint("#ffffff", "#000000", 0.5) == "#808080"
    assert cv.tint("#ff0000", "#000000", 0) == "#000000" and cv.tint("#ff0000", "#000000", 1) == "#ff0000"
    assert cv.tint("#F26D78", "#1E1D2B", 0.2) == "#482d3a"
    assert cv.tint("#fff000", "#000000", 2) == "#ffff00"       # never leaves 00-ff
    assert cv.tint("#ffffff", "#101010", -1) == "#000000"


@pytest.mark.parametrize("bad", ["", "red", "#12"])
def test_tint_rejects_a_bad_colour(bad):
    with pytest.raises((ValueError, IndexError)):
        cv.tint(bad, "#000000")


def test_the_switch_inside_the_download_guard_is_found_by_its_own_name():
    e = cv.Entry("download_guard", "HIGH", "files")
    other = cv.Entry("clipboard_exfil", "HIGH", "text")
    for words in ("defender scan", "On-Demand", "eshield"):
        assert cv.matches(e, {}, "Show All", words) and not cv.matches(other, {}, "Show All", words)
