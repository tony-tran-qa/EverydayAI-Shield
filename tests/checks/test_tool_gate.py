"""The card of the gate in front of the tools of an MCP server."""
from datetime import datetime, timedelta, timezone

import pytest

from checks import check_tool_gate as ck
from gate import chained
from mcp_tools.servers import SWITCHED_OFF, Server

NOON = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
GATE = Server("Claude Desktop: guarded", "guarded", "python.exe", ("-B", "C:\\s\\gate\\in_front.py", "--find", "Claude extension: Tools"))
HOLDS = Server("Claude Desktop: guarded", "guarded", "python.exe", ("C:\\s\\gate\\in_front.py", "--hold", "--find", "Tools"))
OFF, ON = Server("Claude extension: Tools", "Tools", "uv", problem=SWITCHED_OFF), Server("Claude extension: Tools", "Tools", "uv")


@pytest.fixture
def pc(tmp_path, monkeypatch):
    class Pc:
        found = []

        def ran(self, hours=1, **row):
            when = NOON - timedelta(hours=hours)
            chained.append(tmp_path, "tools", {"ts": when.isoformat(), "server": "Tools", "tool": "PowerShell", "decision": "allow", "ran": True, "needs": [], "by": [], "why": "", "who": "", **row}, when, always=True)

        def run(self, **more):
            return ck.run({"checks": {"tool_gate": {"log_folder": str(tmp_path), **more}}})
    box = Pc()
    monkeypatch.setattr(ck, "_now", lambda: NOON)
    monkeypatch.setattr(ck.servers, "find", lambda config: box.found)
    return box


def test_without_a_gate_it_is_optional(pc):
    pc.found = [ON]
    assert pc.run().status == "SKIP" and "optional" in pc.run().message


def test_in_place_and_nothing_ran_yet(pc):
    pc.found = [GATE, OFF]
    r = pc.run()
    assert r.status == "PASS" and r.message == "The gate is in place: Claude extension: Tools" and r.details == ["Claude extension: Tools: the gate only watches", "No call in this time"]
    pc.found = [HOLDS, OFF]
    assert "holds a call back" in pc.run().details[0]


@pytest.mark.parametrize("gate", [GATE, HOLDS])
def test_a_way_around_the_gate_is_told(pc, gate):
    pc.found = [gate, ON]
    r = pc.run()
    assert r.status == "WARN" and r.message == "1 server(s) can be used without the gate" and "Claude extension: Tools can also be used" in r.details[0]


def test_a_server_behind_a_command_of_its_own(pc):
    gate = Server("A: g", "g", "py", ("in_front.py", "--name", "Mine", "--", "a.exe", "--hold"))
    pc.found = [gate, Server("B: x", "x", "a.exe", ("--other",))]
    assert pc.run().status == "PASS" and "only watches" in pc.run().details[0]                       # the --hold is one of the server's own words
    pc.found.append(Server("B: y", "y", "a.exe", ("--hold",)))
    assert "B: y can also" in pc.run().details[0]


def test_a_gate_that_is_switched_off_guards_nothing(pc):
    pc.found = [Server(GATE.key, GATE.name, GATE.command, GATE.args, problem=SWITCHED_OFF), ON]
    assert pc.run().status == "SKIP"


def test_what_ran_without_a_yes_while_it_watches(pc):
    pc.found = [GATE, OFF]
    pc.ran(3), pc.ran(2, decision="ask", needs=["delete"], who="My chat"), pc.ran(1, decision="deny", why="Script from the web"), pc.ran(1, needs=["push"], by=["A-1"]), pc.ran(1, decision="ask", ran=False), pc.ran(25, decision="ask")
    r = pc.run()
    assert r.status == "WARN" and r.message == "2 call(s) ran without a yes from you" and "Tools, PowerShell: Delete a whole folder (from My chat)" in r.details[0] and r.details[1].endswith("Tools, PowerShell: Script from the web")
    assert r.details[-1] == "5 call(s) in the last 24 hours, 1 allowed by you, 1 held back, 1 needed no yes" and "3 call(s) ran" in pc.run(hours=30).message


def test_what_was_held_back_or_allowed_is_fine(pc):
    pc.found = [HOLDS, OFF]
    pc.ran(1, decision="ask", ran=False), pc.ran(1, needs=["push"], by=["A-1"])
    assert pc.run().status == "PASS"
    pc.found = []                                                                                    # the gate was taken out today
    assert pc.run().status == "PASS" and "it was used" in pc.run().message


def test_only_the_newest_lines_are_shown_and_odd_ones_are_passed_over(pc):
    for n in range(8):
        pc.ran(1, decision="ask", needs=["push"], tool=f"t{n}")
    pc.ran(1, ts=5), pc.ran(1, ts="2026-12-25T11:00:00"), pc.ran(1, ts="?")
    r = pc.run()
    assert "t2:" in r.details[0] and r.details[6] == "... and 2 more before that" and r.message.startswith("8 call(s)")


def test_exactly_a_day_ago_still_counts(pc):
    pc.ran(24, decision="ask", needs=["push"])
    assert pc.run().message.startswith("1 call(s)")
    for n in range(5):
        pc.ran(1, decision="ask", needs=["push"])
    assert not any("more before that" in d for d in pc.run().details)


def test_a_server_whose_command_is_not_known_is_no_way_around(pc):
    pc.found = [GATE, Server("Claude extension: Tools", "Tools", "")]
    assert pc.run().status == "PASS"


def test_without_settings_it_reads_the_usual_folder(pc, monkeypatch, tmp_path):
    monkeypatch.setattr(ck, "default_folder", lambda: tmp_path / "none")
    assert ck.run({}).status == "SKIP"
