"""A yes or no in Claude Code: made-up hook events in a temporary folder, from the hook programs to the report."""
import json
import os
import subprocess
import sys
import threading
import time
from collections import Counter
from datetime import date, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import approvals                                                       # noqa: E402
import logchain                                                        # noqa: E402
from ai_evidence import linking, prompts, trust                        # noqa: E402
from ai_evidence.model import NOT_SHOWN, PARTLY, SHOWN, Period, Project       # noqa: E402
from gate import answers, chained, hook                                         # noqa: E402

HOME = "C:\\Work\\Demo-Project"
PERIOD = Period(date(2026, 3, 10), date(2026, 3, 10))
PUSH = {"command": "git push"}


def at(second, minute=0):
    return datetime(2026, 3, 10, 12, minute, second, 500000).astimezone()


class Agent:
    """Sends the events the way Claude Code does: the question has no call number."""

    def __init__(self, folder, log):
        self.folder, self.log = folder, log

    def pre(self, number, when, tool_input=PUSH, tool="Bash", session="s1", cwd=HOME):
        out = hook.run(json.dumps({"hook_event_name": "PreToolUse", "session_id": session, "tool_name": tool, "tool_input": tool_input, "tool_use_id": number, "cwd": cwd}),
                       folder=self.folder, log=self.log, now=when)
        assert out == ""

    def later(self, event, when, number=None, tool_input=PUSH, tool="Bash", session="s1", **more):
        row = answers.row_of(json.dumps({"hook_event_name": event, "session_id": session, "tool_name": tool, "tool_input": tool_input, "tool_use_id": number, **more}), when)
        assert chained.append(self.folder, "answers", row, when)

    def full(self, number, second, asked=True, ran=True, **kw):
        self.pre(number, at(second), **kw)
        kw.pop("cwd", None)
        if asked:
            self.later("PermissionRequest", at(second + 1), **kw)
        if ran:
            self.later("PostToolUse", at(second + 3), number, **kw)


@pytest.fixture
def log(tmp_path):
    return approvals.ApprovalLog(tmp_path / "approvals")


@pytest.fixture
def agent(tmp_path, log):
    return Agent(tmp_path / "gate", log)


def read(agent, period=PERIOD):
    return prompts.read(agent.folder, Project(HOME), period)


def told(p):
    return [(a.needs, a.strength, "" if a.strength else a.untagged) for a in p.actions]


# ---- the program that writes the answers log

def test_only_what_is_needed_is_kept():
    now = at(0)
    row = answers.row_of(json.dumps({"hook_event_name": "PostToolUse", "session_id": "s", "tool_name": "Bash", "tool_use_id": "t1", "permission_mode": "default", "cwd": HOME,
                                     "tool_input": {"command": "echo SECRET", "description": "PRIVATE"}, "tool_response": "RESULT"}), now)
    assert row == {"ts": now.isoformat(), "event": "ran", "tool": "Bash", "session": "s", "id": "t1", "mode": "default", "action": answers.action_hash("Bash", {"command": "echo SECRET"})}
    assert not any(x in json.dumps(row) for x in ("SECRET", "PRIVATE", "RESULT"))


@pytest.mark.parametrize("raw", ["", "x", "[1]", "{}", '{"hook_event_name": "Stop", "tool_name": "x"}', '{"hook_event_name": "PostToolUse"}', '{"hook_event_name": "PostToolUse", "tool_name": 5}',
                                 '{"hook_event_name": ["PostToolUse"], "tool_name": "x"}'])
def test_other_events_are_ignored(raw):
    assert answers.row_of(raw, at(0)) is None


def test_events_get_the_right_word():
    word = lambda e: answers.row_of(json.dumps({"hook_event_name": e, "tool_name": "x"}), at(0))["event"]
    assert [word(e) for e in ("PermissionRequest", "PostToolUse", "PostToolUseFailure")] == ["asked", "ran", "ran"]


def test_action_hash():
    same = answers.action_hash("Bash", {"command": "a", "description": "x", "timeout": 1})
    assert same == answers.action_hash("Bash", {"command": "a"}) and same != answers.action_hash("Bash", {"command": "a "}) and same != answers.action_hash("PowerShell", {"command": "a"})
    assert answers.action_hash("Write", {"a": 1, "b": 2}) == answers.action_hash("Write", {"b": 2, "a": 1}) != answers.action_hash("Write", {"a": 1})
    assert answers.action_hash("X", None) and answers.action_hash("X", {"command": 5}) != answers.action_hash("X", {"command": 6})


def test_the_log_is_chained_and_old_files_go(tmp_path):
    for name in ("answers-2025-03-09.jsonl", "answers-2025-03-11.jsonl", "other-2020-01-01.jsonl"):
        (tmp_path / name).write_text("", encoding="utf-8")
    for i in range(3):
        assert chained.append(tmp_path, "answers", {"ts": "t", "n": i}, at(i))
    path = tmp_path / "answers-2026-03-10.jsonl"
    assert logchain.scan_file(path)[:2] == ([], 3) and [json.loads(x)["n"] for x in path.read_text(encoding="utf-8").splitlines()] == [0, 1, 2]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["answers-2025-03-11.jsonl", "answers-2026-03-10.jsonl", "chain-heads.json", "other-2020-01-01.jsonl"]


def test_many_at_once_keep_the_chain(tmp_path):
    threads = [threading.Thread(target=chained.append, args=(tmp_path, "answers", {"n": i}, at(0))) for i in range(12)]
    [t.start() for t in threads], [t.join() for t in threads]
    assert logchain.scan_file(tmp_path / "answers-2026-03-10.jsonl")[:2] == ([], 12) and not (tmp_path / "log.lock").exists()


def test_a_busy_lock_is_given_up_and_an_old_one_taken_over(tmp_path, monkeypatch):
    monkeypatch.setattr(chained, "LOCK_WAIT", 0.1)
    lock = tmp_path / "log.lock"
    lock.write_text("")
    assert chained.append(tmp_path, "answers", {"n": 1}, at(0)) is False and lock.exists() and not (tmp_path / "answers-2026-03-10.jsonl").exists()
    os.utime(lock, (time.time() - 60,) * 2)
    assert chained.append(tmp_path, "answers", {"n": 1}, at(0)) is True and not lock.exists()


@pytest.mark.parametrize("raw, lines", [('{"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "x"}, "tool_use_id": "t"}', 1), ("broken", 0)])
def test_the_real_program_says_nothing(tmp_path, raw, lines):
    env = {**os.environ, "USERPROFILE": str(tmp_path), "HOME": str(tmp_path)}
    r = subprocess.run([sys.executable, "-B", str(ROOT / "gate" / "answers.py")], input=raw.encode(), capture_output=True, env=env, timeout=30)
    assert (r.returncode, r.stdout, r.stderr) == (0, b"", b"")
    assert sum(len(p.read_text(encoding="utf-8").splitlines()) for p in tmp_path.rglob("answers-*.jsonl")) == lines and (tmp_path / "EverydayAI").exists() is bool(lines)


# ---- what the gate adds to its line

def test_the_gate_line_carries_what_ties_it_together(agent):
    agent.pre("t1", at(0), {"command": "# approval A-0004\ngit push"})
    row = json.loads(next(agent.folder.glob("gate-*.jsonl")).read_text(encoding="utf-8"))
    assert (row["id"], row["cwd"], row["needs"], row["tags"]) == ("t1", HOME, ["push"], ["A-0004"]) and row["action"] == answers.action_hash("Bash", {"command": "# approval A-0004\ngit push"})


@pytest.mark.parametrize("tool, tool_input, needs", [("Write", {"file_path": "C:\\u\\.claude\\settings.json"}, ["settings"]), ("Read", {"file_path": "C:\\u\\.claude\\settings.json"}, []),
                                                     ("Edit", {"file_path": "a.py"}, []), ("Bash", {"command": "ls"}, []), ("X", None, [])])
def test_what_needs_a_yes_in_other_tools(tool, tool_input, needs):
    assert hook.facts({"tool_name": tool, "tool_input": tool_input})["needs"] == needs


def test_a_fault_in_the_extra_facts_never_stops_the_gate(agent, monkeypatch):
    monkeypatch.setattr(linking, "load_needs", lambda: 1 / 0)
    agent.pre("t1", at(0))
    row = json.loads(next(agent.folder.glob("gate-*.jsonl")).read_text(encoding="utf-8"))
    assert row["decision"] == "allow" and "needs" not in row and read(agent).actions == []


# ---- working out the answer

def test_the_four_outcomes(agent):
    agent.full("yes", 0)
    agent.full("no", 10, ran=False)
    agent.full("rule", 20, asked=False)
    agent.full("stopped", 30, asked=False, ran=False)
    p = read(agent)
    assert told(p) == [(["push"], "seen", ""), (["push"], "", "a setting allowed it, nobody was asked")] and p.refused == 1 and p.problem == ""
    assert p.actions[0].day == "2026-03-10" and [a.when.second for a in p.actions] == [0, 20]


def test_a_failed_run_was_still_allowed(agent):
    agent.pre("t", at(0))
    agent.later("PermissionRequest", at(1))
    agent.later("PostToolUseFailure", at(2), "t")
    assert told(read(agent)) == [(["push"], "seen", "")]


def test_a_changed_action_does_not_inherit_the_yes(agent):
    agent.pre("t", at(0))
    agent.later("PermissionRequest", at(1), tool_input={"command": "git push other"})
    agent.later("PostToolUse", at(2), "t")
    assert told(read(agent)) == [(["push"], "", "a setting allowed it, nobody was asked")]


def test_the_same_action_twice(agent):
    agent.full("a", 0, ran=False)
    agent.full("b", 10)
    p = read(agent)
    assert told(p) == [(["push"], "seen", "")] and p.refused == 1
    agent.full("c", 20, asked=False)
    assert Counter(a.strength for a in read(agent).actions) == Counter({"seen": 1, "": 1})


def test_a_question_belongs_to_the_newest_call(agent):
    agent.full("a", 0, asked=False)
    agent.full("b", 10)
    assert [a.strength for a in read(agent).actions] == ["", "seen"]


def test_a_question_with_a_number_is_still_only_a_question(agent):
    agent.pre("t", at(0))
    agent.later("PermissionRequest", at(1), "t")
    agent.later("PostToolUse", at(2), ["odd"])
    p = read(agent)
    assert p.actions == [] and p.refused == 1


def test_two_questions_at_once(agent):
    agent.pre("a", at(0)), agent.pre("b", at(1))
    agent.later("PermissionRequest", at(2)), agent.later("PermissionRequest", at(3))
    agent.later("PostToolUse", at(4), "a"), agent.later("PostToolUse", at(5), "b")
    assert [a.strength for a in read(agent).actions] == ["seen", "seen"]


def test_a_question_from_another_session_or_before_the_call_does_not_count(agent):
    agent.later("PermissionRequest", at(1))
    agent.later("PermissionRequest", at(12), session="s2")
    agent.pre("t", at(10))
    agent.later("PostToolUse", at(13), "t")
    assert [a.strength for a in read(agent).actions] == [""]


def test_answers_not_recorded(agent):
    agent.pre("t", at(0))
    assert told(read(agent)) == [(["push"], "", "Claude Code's answer was not recorded")]
    agent.full("u", 10, session="s2")
    assert [a.untagged for a in read(agent).actions if not a.strength] == ["Claude Code's answer was not recorded"]


def test_only_this_project_and_only_what_needs_a_yes(agent):
    agent.full("a", 0, cwd="C:\\Other")
    agent.full("b", 10, tool_input={"command": "ls"})
    assert read(agent).actions == []
    agent.full("c", 20, cwd="C:\\Other", tool_input={"command": f"cd {HOME}\ngit push"})
    agent.full("d", 30, cwd=HOME + "\\src")
    assert len(read(agent).actions) == 2


def test_a_changed_answers_log_is_not_used(agent):
    agent.full("t", 0)
    path = next(agent.folder.glob("answers-*.jsonl"))
    path.write_text(path.read_text(encoding="utf-8").replace('"asked"', '"ran"'), encoding="utf-8")
    assert "changed outside the program" in read(agent).problem
    path.write_text(path.read_text(encoding="utf-8").replace('"mode"', '"made"').replace('"event": "ran", "kinds"', '"event": "asked", "kinds"'), encoding="utf-8")
    p = read(agent)
    assert '"asked"' in path.read_text(encoding="utf-8") and "changed outside the program" in p.problem and [a.strength for a in p.actions] == [""]


def test_broken_lines_and_missing_folders(agent, tmp_path):
    assert read(agent) == prompts.Prompts()
    agent.full("t", 0)
    with open(next(agent.folder.glob("gate-*.jsonl")), "a", encoding="utf-8") as fh:
        fh.write('x\n[1]\n{"ts": 5}\n{"ts": "2026-03-10T12:00:09", "needs": ["push"], "session": "s1", "text": "Demo-Project"}\n{"needs": ["push"]}\n{"ts": "2026-03-10T12:00:00", "needs": ["push"]}\n')
    assert len(read(agent).actions) == 1


# ---- in the report

def answer(agent, log, extra=()):
    p = read(agent)
    work = linking.Collector()
    work.actions = [*extra, *p.actions]
    return trust.approvals_answer(log, PERIOD, work, at(0, 30), p)


def test_a_yes_in_claude_code_is_seen(agent, log):
    agent.full("a", 0)
    a = answer(agent, log)
    assert a.result == SHOWN and dict(a.facts)["Signed / confirmed / seen / reported"] == "0 / 0 / 1 / 0" and "1 of 1" in a.summary and not any(f[0].startswith("Asked") for f in a.facts)
    agent.full("b", 10, ran=False)
    agent.full("c", 20, asked=False)
    a = answer(agent, log)
    assert a.result == PARTLY and dict(a.facts)["Asked in Claude Code and not run: no, or cancelled"] == 1
    assert next(t for t in a.tables if t["title"].startswith("Why"))["rows"] == [("a setting allowed it, nobody was asked", 1)]


def test_a_number_from_a_chat_still_works_there(agent, log):
    log._clock = lambda: at(0)
    log.give("yes", ["push"], "s", 1)
    agent.full("a", 5, asked=False, tool_input={"command": "# approval A-0001\ngit push"})
    a = answer(agent, log)
    assert dict(a.facts)["Signed / confirmed / seen / reported"] == "0 / 0 / 0 / 1"


def test_a_seen_yes_does_not_use_up_a_number(agent, log):
    log._clock = lambda: at(0)
    log.give("yes", ["push"], "s", 1, uses=1)
    tagged = {"command": "# approval A-0001\ngit push"}
    agent.full("a", 5, tool_input=tagged)
    agent.full("b", 20, asked=False, tool_input=tagged)
    assert dict(answer(agent, log).facts)["Signed / confirmed / seen / reported"] == "0 / 0 / 1 / 1"


def test_the_problem_is_said_first(agent, log):
    agent.full("a", 0)
    path = next(agent.folder.glob("answers-*.jsonl"))
    path.write_text(path.read_text(encoding="utf-8").replace('"asked"', '"ran"'), encoding="utf-8")
    a = answer(agent, log)
    assert a.result == NOT_SHOWN and a.limits[0].startswith("The agent gate's logs")


def test_the_whole_report_counts_them(agent, log, tmp_path, monkeypatch):
    from ai_evidence import __main__ as cli
    from ai_evidence.inventory import Inventory
    agent.full("a", 0)
    agent.full("b", 10, asked=False)
    agent.full("c", 20, ran=False)
    project = Project(HOME)
    nothing = Inventory(project, expand=lambda t: str(tmp_path / "none"), which=lambda n: None)
    answers_, _p, measures, days = cli.build(project, PERIOD, folder=tmp_path / "act", gate=agent.folder, log=log, inventory=nothing, now=at(0, 30))
    assert measures["linked"] == 50.0 and days["2026-03-10"]["needed"] == 2 and days["2026-03-10"]["approved"] == 1 and "1 of 2" in answers_[2].summary and answers_[2].facts[-1][1] == 1
