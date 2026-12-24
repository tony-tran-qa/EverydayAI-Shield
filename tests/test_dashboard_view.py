"""dashboard_view: grouping by status, the filter values, folding and the personal setting (pure logic, no display)."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import dashboard_view as dv


def R(check_id, status, severity="MEDIUM"):
    return SimpleNamespace(check_id=check_id, status=status, severity=severity)


SAMPLE = [R("a_pass", "PASS", "HIGH"), R("b_warn", "WARN"), R("c_risk", "WARN-RISK", "HIGH"), R("d_pass", "PASS", "CRITICAL"),
          R("e_warn", "WARN", "HIGH"), R("f_skip", "SKIP", "LOW"), R("g_fail", "FAIL", "CRITICAL"), R("h_error", "ERROR", "LOW")]


def statuses(groups):
    return [g.status for g in groups]


# ---- grouping -----------------------------------------------------------------------------------------------------------

def test_groups_are_ordered_worst_first():
    assert statuses(dv.group(SAMPLE)) == ["FAIL", "ERROR", "WARN-RISK", "WARN", "PASS", "SKIP"]


def test_status_order_constant_is_the_documented_one():
    assert dv.STATUS_ORDER == ("FAIL", "ERROR", "WARN-RISK", "WARN", "PASS", "SKIP")
    assert dv.QUIET == ("PASS", "SKIP")


def test_only_statuses_with_results_get_a_group():
    assert statuses(dv.group([R("x", "PASS"), R("y", "PASS")])) == ["PASS"]


def test_inside_a_group_highest_severity_first_then_name():
    g = {x.status: x for x in dv.group(SAMPLE)}
    assert [r.check_id for r in g["WARN"].items] == ["e_warn", "b_warn"]          # HIGH before MEDIUM
    assert [r.check_id for r in g["PASS"].items] == ["d_pass", "a_pass"]          # CRITICAL before HIGH
    same = dv.group([R("zeta", "WARN"), R("alpha", "WARN"), R("mid", "WARN")])[0]
    assert [r.check_id for r in same.items] == ["alpha", "mid", "zeta"]


def test_severity_order_puts_unknown_severity_last_and_ignores_case():
    g = dv.group([R("a_weird", "WARN", "weird"), R("b_low", "WARN", "low"), R("c_crit", "WARN", "critical")])[0]
    assert [r.check_id for r in g.items] == ["c_crit", "b_low", "a_weird"]


def test_unknown_status_goes_last_alphabetically():
    assert statuses(dv.group([R("x", "ZZZ"), R("y", "PASS"), R("z", "AAA")])) == ["PASS", "AAA", "ZZZ"]


def test_the_order_is_stable_between_scans():
    assert statuses(dv.group(list(reversed(SAMPLE)))) == statuses(dv.group(SAMPLE))
    a = [[r.check_id for r in g.items] for g in dv.group(SAMPLE)]
    b = [[r.check_id for r in g.items] for g in dv.group(list(reversed(SAMPLE)))]
    assert a == b


def test_group_of_nothing_is_empty():
    assert dv.group([]) == [] and dv.group(None) == []


def test_group_count_property():
    assert [g.count for g in dv.group(SAMPLE)] == [1, 1, 1, 2, 2, 1]


def test_results_without_attributes_do_not_crash():
    odd = [SimpleNamespace(), SimpleNamespace(status=None)]
    dv.group(odd)


def test_does_not_change_the_list_it_is_given():
    before = list(SAMPLE)
    dv.group(SAMPLE)
    assert SAMPLE == before


# ---- counts, filter values and labels -----------------------------------------------------------------------------------

def test_counts_include_every_known_status_with_zero():
    c = dv.counts(dv.group([R("x", "PASS")]))
    assert c == {"FAIL": 0, "ERROR": 0, "WARN-RISK": 0, "WARN": 0, "PASS": 1, "SKIP": 0}


def test_counts_include_an_unknown_status():
    assert dv.counts(dv.group([R("x", "ODD")]))["ODD"] == 1


def test_filter_values_order():
    assert dv.filter_values([]) == ["Show All", "Needs attention", "FAIL", "ERROR", "WARN-RISK", "WARN", "PASS", "SKIP"]
    assert dv.filter_values(dv.group([R("x", "ODD")]))[-1] == "ODD"


def test_filter_labels_carry_counts_and_list_zero_statuses():
    labels = dv.filter_labels(dv.group(SAMPLE))
    assert labels["Show All"] == "Show All (8)"
    assert labels["Needs attention"] == "Needs attention (5)"      # FAIL 1 + ERROR 1 + WARN-RISK 1 + WARN 2
    assert labels["WARN"] == "WARN (2)" and labels["SKIP"] == "SKIP (1)"
    assert dv.filter_labels([])["FAIL"] == "FAIL (0)"
    assert dv.filter_labels([])["Show All"] == "Show All (0)"


def test_filter_labels_count_an_unknown_status_in_show_all_but_not_in_attention_quiet_rule():
    labels = dv.filter_labels(dv.group([R("x", "ODD"), R("y", "PASS")]))
    assert labels["Show All"] == "Show All (2)"
    assert labels["Needs attention"] == "Needs attention (1)"      # an unknown status is not known to be quiet
    assert labels["ODD"] == "ODD (1)"


def test_valid_filter_keeps_known_values_and_resets_others():
    groups = dv.group(SAMPLE)
    for value in dv.filter_values(groups):
        assert dv.valid_filter(value, groups) == value
    assert dv.valid_filter("nonsense", groups) == "Show All"
    assert dv.valid_filter(None, groups) == "Show All"
    assert dv.valid_filter("ODD", groups) == "Show All"            # an unknown status that no longer occurs


# ---- what is visible ----------------------------------------------------------------------------------------------------

def shown(selected, collapsed, results=SAMPLE):
    return [(g.status, expanded) for g, expanded in dv.visible(dv.group(results), selected, collapsed)]


def test_show_all_lists_every_group_and_folds_the_chosen_ones():
    assert shown("Show All", ["PASS", "SKIP"]) == [("FAIL", True), ("ERROR", True), ("WARN-RISK", True), ("WARN", True),
                                                   ("PASS", False), ("SKIP", False)]
    assert all(e for _, e in shown("Show All", []))


def test_needs_attention_leaves_out_pass_and_skip_only():
    assert [s for s, _ in shown("Needs attention", [])] == ["FAIL", "ERROR", "WARN-RISK", "WARN"]
    assert shown("Needs attention", ["WARN"])[-1] == ("WARN", False)            # folding still applies


def test_one_status_shows_only_that_group_open_even_when_folded():
    assert shown("PASS", ["PASS", "SKIP"]) == [("PASS", True)]
    assert shown("WARN-RISK", []) == [("WARN-RISK", True)]


def test_a_status_without_results_shows_nothing():
    assert shown("FAIL", [], [R("x", "PASS")]) == []


def test_none_collapsed_means_everything_open():
    assert all(e for _, e in shown("Show All", None))


def test_empty_text():
    assert dv.empty_text("Needs attention") == "Nothing needs attention."
    assert dv.empty_text("Show All") == "No scan results yet."
    assert dv.empty_text("FAIL") == "No checks with status FAIL."


def test_summary_line_says_so_while_a_filter_is_active():
    groups = dv.group(SAMPLE)
    assert dv.summary(groups, "Show All") == dv.summary(groups)
    assert dv.summary(groups, "WARN").endswith("  |  filter: WARN, 2 shown")
    assert dv.summary(groups, "Needs attention").endswith("  |  filter: Needs attention, 5 shown")
    assert dv.summary(groups, "PASS").endswith("filter: PASS, 2 shown")                # a folded group still counts as shown when chosen
    assert dv.summary(groups, "WARN").startswith("8 checks: 1 FAIL")                  # the counts still cover every result
    assert dv.summary([], "WARN") == "No results yet"


def test_summary_line():
    assert dv.summary(dv.group(SAMPLE)) == "8 checks: 1 FAIL, 1 ERROR, 1 WARN-RISK, 2 WARN, 2 PASS, 1 SKIP"
    assert dv.summary(dv.group([R("x", "PASS")])) == "1 check: 1 PASS"
    assert dv.summary([]) == "No results yet"


# ---- the folded list ----------------------------------------------------------------------------------------------------

def test_default_folds_pass_and_skip():
    assert dv.DEFAULT_COLLAPSED == ("PASS", "SKIP")
    assert dv.read_collapsed({}) == ["PASS", "SKIP"]
    assert dv.read_collapsed(None) == ["PASS", "SKIP"]


def test_read_collapsed_uses_the_saved_list_also_when_empty():
    assert dv.read_collapsed({"dashboard_view": {"collapsed": ["WARN"]}}) == ["WARN"]
    assert dv.read_collapsed({"dashboard_view": {"collapsed": []}}) == []


def test_read_collapsed_falls_back_on_bad_values():
    for bad in ("text", 5, ["PASS"], {"dashboard_view": "x"}, {"dashboard_view": {}}, {"dashboard_view": {"collapsed": "PASS"}},
                {"dashboard_view": {"collapsed": 5}}, {"dashboard_view": None}):
        assert dv.read_collapsed(bad) == ["PASS", "SKIP"]


def test_normalize_collapsed_drops_junk_duplicates_and_caps_the_length():
    assert dv.normalize_collapsed(["PASS", "PASS", 3, "", None, "WARN"]) == ["PASS", "WARN"]
    assert len(dv.normalize_collapsed([f"S{i}" for i in range(100)])) == 20
    assert dv.normalize_collapsed(("SKIP",)) == ["SKIP"]
    assert dv.normalize_collapsed({"PASS"}) == ["PASS", "SKIP"]       # not a list: the default


def test_toggled_adds_and_removes_without_changing_the_input():
    start = ["PASS", "SKIP"]
    assert dv.toggled(start, "PASS") == ["SKIP"]
    assert dv.toggled(start, "WARN") == ["PASS", "SKIP", "WARN"]
    assert start == ["PASS", "SKIP"]
    assert dv.toggled(None, "WARN") == ["PASS", "SKIP", "WARN"]


def test_read_filter_returns_the_saved_text_or_show_all():
    assert dv.read_filter({"dashboard_view": {"filter": "WARN"}}) == "WARN"
    for bad in (None, {}, "text", {"dashboard_view": None}, {"dashboard_view": {}}, {"dashboard_view": {"filter": 5}},
                {"dashboard_view": {"filter": ""}}, {"dashboard_view": {"filter": "   "}}, {"dashboard_view": {"filter": None}}):
        assert dv.read_filter(bad) == "Show All"


def test_with_setting_keeps_the_other_keys_and_the_input():
    local = {"keep": 1, "dashboard_view": {"collapsed": ["PASS"]}}
    out = dv.with_setting(local, "filter", "WARN")
    assert out == {"keep": 1, "dashboard_view": {"collapsed": ["PASS"], "filter": "WARN"}}
    assert local == {"keep": 1, "dashboard_view": {"collapsed": ["PASS"]}}
    assert dv.with_setting({"dashboard_view": 3}, "filter", "x") == {"dashboard_view": {"filter": "x"}}


def test_with_collapsed_keeps_other_keys_and_does_not_change_the_input():
    local = {"keep": 1, "dashboard_view": {"other": True, "collapsed": ["PASS"]}}
    out = dv.with_collapsed(local, ["SKIP"])
    assert out == {"keep": 1, "dashboard_view": {"other": True, "collapsed": ["SKIP"]}}
    assert local["dashboard_view"]["collapsed"] == ["PASS"]
    assert dv.with_collapsed({}, ["PASS", "PASS", 3, ""]) == {"dashboard_view": {"collapsed": ["PASS"]}}
    assert dv.with_collapsed({}, ["A"]) == {"dashboard_view": {"collapsed": ["A"]}}
    assert dv.with_collapsed({"dashboard_view": 5}, ["A"]) == {"dashboard_view": {"collapsed": ["A"]}}


# ---- saving to config.local.json ----------------------------------------------------------------------------------------

def test_save_creates_the_local_file_and_never_touches_config_json(tmp_path):
    cfg = tmp_path / "config.json"
    cfg.write_text('{"a": 1}', encoding="utf-8")
    ok, why = dv.save_collapsed_local(cfg, ["WARN"])
    assert (ok, why) == (True, "")
    assert json.loads((tmp_path / "config.local.json").read_text(encoding="utf-8")) == {"dashboard_view": {"collapsed": ["WARN"]}}
    assert cfg.read_text(encoding="utf-8") == '{"a": 1}'


def test_save_filter_keeps_the_folded_groups_and_the_other_way_round(tmp_path):
    cfg = tmp_path / "config.json"
    cfg.write_text('{"a": 1}', encoding="utf-8")
    assert dv.save_collapsed_local(cfg, ["WARN"]) == (True, "")
    assert dv.save_filter_local(cfg, "PASS") == (True, "")
    data = json.loads((tmp_path / "config.local.json").read_text(encoding="utf-8"))
    assert data == {"dashboard_view": {"collapsed": ["WARN"], "filter": "PASS"}}
    assert dv.save_collapsed_local(cfg, ["SKIP"]) == (True, "")
    assert json.loads((tmp_path / "config.local.json").read_text(encoding="utf-8"))["dashboard_view"] == {"collapsed": ["SKIP"], "filter": "PASS"}
    import config_layers
    merged = config_layers.load(cfg)
    assert dv.read_filter(merged) == "PASS" and dv.read_collapsed(merged) == ["SKIP"]


def test_save_filter_cuts_a_long_value_and_leaves_an_unreadable_file_alone(tmp_path):
    cfg = tmp_path / "config.json"
    dv.save_filter_local(cfg, "x" * 100)
    assert len(json.loads((tmp_path / "config.local.json").read_text(encoding="utf-8"))["dashboard_view"]["filter"]) == 40
    (tmp_path / "config.local.json").write_text("{bad", encoding="utf-8")
    ok, why = dv.save_filter_local(cfg, "WARN")
    assert ok is False and "JSONDecodeError" in why
    assert (tmp_path / "config.local.json").read_text(encoding="utf-8") == "{bad"


def test_save_keeps_the_other_local_settings(tmp_path):
    cfg = tmp_path / "config.json"
    (tmp_path / "config.local.json").write_text(json.dumps({"mine": {"x": 1}, "dashboard_view": {"collapsed": ["PASS"]}}), encoding="utf-8")
    assert dv.save_collapsed_local(cfg, ["SKIP"])[0] is True
    data = json.loads((tmp_path / "config.local.json").read_text(encoding="utf-8"))
    assert data == {"mine": {"x": 1}, "dashboard_view": {"collapsed": ["SKIP"]}}


def test_save_leaves_an_unreadable_local_file_alone(tmp_path):
    cfg = tmp_path / "config.json"
    bad = tmp_path / "config.local.json"
    bad.write_text("{not json", encoding="utf-8")
    ok, why = dv.save_collapsed_local(cfg, ["WARN"])
    assert ok is False and "config.local.json" in why and "JSONDecodeError" in why
    assert bad.read_text(encoding="utf-8") == "{not json"


def test_save_leaves_a_local_file_that_is_not_an_object_alone(tmp_path):
    bad = tmp_path / "config.local.json"
    bad.write_text("[1, 2]", encoding="utf-8")
    ok, why = dv.save_collapsed_local(tmp_path / "config.json", ["WARN"])
    assert ok is False and "not a JSON object" in why
    assert bad.read_text(encoding="utf-8") == "[1, 2]"


def test_save_reports_a_write_failure_instead_of_raising(tmp_path):
    def boom(path, data):
        raise OSError("disk full")
    ok, why = dv.save_collapsed_local(tmp_path / "config.json", ["WARN"], write_json=boom)
    assert ok is False and "could not be written" in why and "OSError" in why
    assert not (tmp_path / "config.local.json").exists()


def test_what_is_saved_is_read_back_as_the_setting(tmp_path):
    import config_layers
    cfg = tmp_path / "config.json"
    cfg.write_text('{"a": 1}', encoding="utf-8")
    dv.save_collapsed_local(cfg, ["PASS"])
    assert dv.read_collapsed(config_layers.load(cfg)) == ["PASS"]


def test_save_collapsed_is_not_pushed_into_config_json_by_save_and_apply(tmp_path):
    """The Configure tab's Save & Apply must keep the personal setting in config.local.json (config_layers rule)."""
    import config_layers
    cfg = tmp_path / "config.json"
    cfg.write_text('{"a": 1}', encoding="utf-8")
    dv.save_collapsed_local(cfg, ["PASS"])
    working = config_layers.load(cfg)
    working["a"] = 2
    config_layers.save(working, cfg)
    assert "dashboard_view" not in json.loads(cfg.read_text(encoding="utf-8"))
    assert json.loads(cfg.read_text(encoding="utf-8"))["a"] == 2
    assert dv.read_collapsed(config_layers.load(cfg)) == ["PASS"]


def test_the_tracked_config_json_has_no_personal_dashboard_setting():
    root = Path(__file__).resolve().parent.parent / "config.json"
    if not root.is_file():
        pytest.skip("config.json is not part of this working copy")
    assert "dashboard_view" not in json.loads(root.read_text(encoding="utf-8"))


# ---- the details of one card

@pytest.mark.parametrize("count, shown, hidden", [(0, 0, 0), (15, 15, 0), (16, 16, 0), (17, 15, 2), (40, 15, 25)])
def test_no_line_is_left_out_silently(count, shown, hidden):
    lines = [f"l{n}" for n in range(count)]
    first, rest = dv.split_details(lines)
    assert (len(first), len(rest)) == (shown, hidden) and first + rest == lines


def test_details_may_be_missing():
    assert dv.split_details(None) == ([], [])


def test_the_copied_text_holds_everything():
    result = SimpleNamespace(check_id="ai_sanity", status="FAIL", severity="HIGH", timestamp="2026-12-23T21:20:32.123456", message="23 findings",
                             details=[f"l{n}" for n in range(40)], remediation="Open the Handler")
    text = dv.card_text(result, "Shield v1").split("\n")
    assert text[:5] == ["Ai Sanity (ai_sanity)", "Status: FAIL   Severity: HIGH   Checked: 2026-12-23 21:20:32   Shield v1", "23 findings", "", "Details:"]
    assert text[5:45] == [f"  l{n}" for n in range(40)] and text[45:] == ["", "Remediation:", "  Open the Handler"]


def test_the_copied_text_of_a_card_without_details():
    result = SimpleNamespace(check_id="x", status="PASS", severity="LOW", timestamp="", message="ok", details=[], remediation="")
    assert dv.card_text(result) == "X (x)\nStatus: PASS   Severity: LOW   Checked: \nok"
