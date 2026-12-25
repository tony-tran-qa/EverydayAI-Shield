"""The line with which a command says who gave it and why, and how the report counts it."""
from collections import Counter

import pytest

from ai_evidence import activity, said
from ai_evidence.model import Project
from tests.evidence.test_report import D1, HOME, PERIOD, row, write_day


@pytest.mark.parametrize("text, name", [
    ("# who: Shield chat | why: runs the tests\npytest", "Shield chat"), ("#who:A|why:b", "A"), ("cd x\n  #\twho:\tMy chat\t|\twhy:\tz", "My chat"),
    ('pwsh -Command "# who: One | why: two"', "One"), ("# who: One | why: a\n# who: Two | why: b", "One"),
    ("", ""), ("# who: One", ""), ("# who: One | why:", ""), ("# who: One | why: \nnext", ""), ("# who: | why: x", ""), ("# who:   | why: x", ""),
    ("# who: One\n| why: x", ""), ("# who: One\ntwo | why: x", ""), ("who: One | why: x", ""), ("# approval A-0001", "")])
def test_who(text, name):
    assert said.who(text) == name


def test_a_long_name_is_cut():
    assert said.who(f"# who: {'n' * 41} | why: x") == "n" * 40
    assert said.who(f"# who: {'n' * 39} m | why: x") == "n" * 39


def facts(t):
    a = activity.answer(t, Counter())
    return dict(a.facts)["Commands Windows logged / of these, with a line that says who and why"], next((x for x in a.tables if x["title"].startswith("Who gave")), None), a


def test_seen_and_said_are_counted_by_command_and_cloud_work_stays_apart(tmp_path):
    one, two = f"# who: Chat A | why: private reason\ncd {HOME}", f"# who: Chat B | why: x\ncd {HOME}"
    write_day(tmp_path, D1, [row(one), row(one, source="proc"), row(two), row(f"cd {HOME}"), row(f"cd {HOME} 2", command_sha1=""), row(f"cd {HOME} 3", command_sha1=""),
                             row(one + " cloud", actor="claude-cld", source="reported"), row(one + " you", actor="unknown")])
    t = activity.tally(tmp_path, Project(HOME), PERIOD)
    count, table, a = facts(t)
    assert count == "5 / 2" and t.self_reported == 1
    assert table["columns"] == ["Who", "Commands"] and sorted(table["rows"]) == [("Chat A", 1), ("Chat B", 1)]
    assert "private reason" not in repr(a) and any("vendor's cloud" in x for x in a.limits)
    assert {x["columns"][1] for x in a.tables if x is not table} == {"Records"}


def test_the_same_command_keeps_its_name_when_a_later_record_lost_the_line(tmp_path):
    line = f"# who: Chat A | why: x\ncd {HOME}"
    write_day(tmp_path, D1, [row(line, command_sha1="s"), row(f"cd {HOME}", command_sha1="s")])
    assert facts(activity.tally(tmp_path, Project(HOME), PERIOD))[0] == "1 / 1"


def test_no_line_at_all_gives_no_table(tmp_path):
    write_day(tmp_path, D1, [row(f"cd {HOME}")])
    count, table, _a = facts(activity.tally(tmp_path, Project(HOME), PERIOD))
    assert count == "1 / 0" and table is None
