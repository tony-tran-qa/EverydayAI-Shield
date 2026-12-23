"""The gate's day files: chained lines, one writer at a time, and what an edit looks like afterwards."""
import json
import os
import subprocess
import sys
import threading
import time
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest

import approvals
import logchain
from ai_evidence import prompts, trust
from ai_evidence.model import PARTLY, Period, Project
from gate import chained, hook

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 3, 10, 12, 0, 0).astimezone()
NAME = "gate-2026-03-10.jsonl"


def fill(folder, n=4, kind="gate", now=NOW):
    for i in range(n):
        assert chained.append(folder, kind, {"n": i}, now)
    return folder / f"{kind}-{now:%Y-%m-%d}.jsonl"


def edit(path, change):
    lines = path.read_bytes().splitlines(keepends=True)
    path.write_bytes(b"".join(change(lines)))


def heads(folder):
    return logchain.load_heads(folder)["files"]


def test_every_line_follows_the_one_before(tmp_path):
    path = fill(tmp_path)
    assert logchain.scan_file(path, heads(tmp_path)[NAME])[:3] == ([], 4, 0) and chained.problems(tmp_path) == {}
    assert heads(tmp_path)[NAME] == {"rows": 4, "head": logchain.chains_of(r for r, _n, _d in logchain.read_lines(path))[-1]}


@pytest.mark.parametrize("change, words", [
    (lambda x: [x[0], x[1].replace(b'"n": 1', b'"n": 9'), *x[2:]], "line 2: this row, or a row before it, was edited"), (lambda x: [x[0], *x[2:]], "line 2: this row"),
    (lambda x: [*x[:2], b'{"n": 5}\n', *x[2:]], "line 3: a row without a chain value"), (lambda x: x[:-1], "line 4: the end of the file was cut off"), (lambda x: [*x, b"zzz\n"], "line 5: this line is not readable")])
def test_each_kind_of_edit_is_said_and_stays_said(tmp_path, change, words):
    path = fill(tmp_path)
    edit(path, change)
    [text] = chained.problems(tmp_path).values()
    assert text.startswith(f"{NAME}, {words}")
    fill(tmp_path, 2)
    assert len(chained.problems(tmp_path)) == 1


def test_a_deleted_file_is_said_also_after_it_was_started_again(tmp_path):
    path = fill(tmp_path)
    path.unlink()
    assert chained.problems(tmp_path) == {f"{NAME}:gone": f"{NAME} is gone"} and chained.problems(tmp_path, {"gate-2026-03-11.jsonl"}) == {}
    fill(tmp_path, 1)
    [text] = chained.problems(tmp_path).values()
    assert "cut off or replaced" in text


def test_lines_from_before_the_chain_are_not_a_problem(tmp_path):
    (tmp_path / NAME).write_text('{"n": 1}\n{"n": 2}\n', encoding="utf-8")
    fill(tmp_path, 2)
    assert chained.problems(tmp_path) == {} and heads(tmp_path)[NAME]["rows"] == 2 and b"\n\n" not in (tmp_path / NAME).read_bytes()


def test_a_file_that_was_chained_before_ends_were_remembered(tmp_path):
    fill(tmp_path, 3)
    (tmp_path / logchain.HEADS_NAME).unlink()
    fill(tmp_path, 1)
    assert heads(tmp_path)[NAME]["rows"] == 4 and chained.problems(tmp_path) == {}


def test_an_end_that_was_not_remembered_is_not_a_cut(tmp_path):
    path = fill(tmp_path, 2)
    before = (tmp_path / logchain.HEADS_NAME).read_bytes()
    fill(tmp_path, 1)
    (tmp_path / logchain.HEADS_NAME).write_bytes(before)                 # the program stopped between the line and the note about the end
    fill(tmp_path, 1)
    assert chained.problems(tmp_path) == {} and heads(tmp_path)[NAME]["head"] == logchain.scan_file(path)[3]


def test_only_the_end_of_a_long_file_is_read(tmp_path, monkeypatch):
    monkeypatch.setattr(chained, "TAIL", 300)
    fill(tmp_path, 1)
    chained.append(tmp_path, "gate", {"n": "x" * 1000}, NOW)            # one line longer than the end that is read
    fill(tmp_path, 3)
    assert chained.problems(tmp_path) == {}
    monkeypatch.setattr(chained, "_all_chains", lambda p: 1 / 0)
    fill(tmp_path, 1)


def test_a_torn_last_line_does_not_swallow_the_next(tmp_path):
    path = fill(tmp_path, 2)
    with open(path, "ab") as fh:
        fh.write(b'{"n": 3, "cha')
    fill(tmp_path, 1)
    [text] = chained.problems(tmp_path).values()
    assert "line 3: this line is not readable" in text and logchain.scan_file(path)[1] == 3


def test_a_damaged_note_about_the_ends_is_kept_aside(tmp_path):
    fill(tmp_path, 2)
    (tmp_path / logchain.HEADS_NAME).write_text("{broken", encoding="utf-8")
    assert list(chained.problems(tmp_path)) == ["heads"]
    fill(tmp_path, 1)
    assert chained.problems(tmp_path) == {} and len(list(tmp_path.glob("*.bad-*"))) == 1


def test_old_days_go_and_are_forgotten(tmp_path):
    fill(tmp_path, 1, now=NOW - timedelta(days=400)), fill(tmp_path, 1, kind="answers", now=NOW - timedelta(days=400))
    fill(tmp_path, 1)
    assert sorted(heads(tmp_path)) == ["answers-2025-02-03.jsonl", NAME] and chained.problems(tmp_path) == {}


def test_only_the_files_asked_for_are_looked_at(tmp_path):
    edit(fill(tmp_path), lambda x: x[1:])
    assert len(chained.problems(tmp_path, {NAME})) == 1 and chained.problems(tmp_path, {"gate-2026-03-11.jsonl"}) == {}


def test_the_gate_never_drops_a_line(tmp_path, monkeypatch):
    monkeypatch.setattr(chained, "LOCK_WAIT", 0.05)
    (tmp_path / chained.LOCK).write_text("")
    hook.run(json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}}), folder=tmp_path, log=approvals.ApprovalLog(tmp_path / "a"), now=NOW)
    assert len((tmp_path / NAME).read_bytes().splitlines()) == 1


def test_no_folder_no_problem(tmp_path):
    assert chained.problems(tmp_path / "none") == {}


def test_two_kinds_and_many_writers_at_once(tmp_path):
    jobs = [threading.Thread(target=chained.append, args=(tmp_path, kind, {"n": i}, NOW)) for i in range(15) for kind in ("gate", "answers")]
    [j.start() for j in jobs], [j.join() for j in jobs]
    assert chained.problems(tmp_path) == {} and [h["rows"] for h in heads(tmp_path).values()] == [15, 15] and not (tmp_path / chained.LOCK).exists()


def test_a_busy_folder_leaves_a_gate_line_without_a_chain_value(tmp_path, monkeypatch):
    path = fill(tmp_path, 1)
    monkeypatch.setattr(chained, "LOCK_WAIT", 0.05)
    lock = tmp_path / chained.LOCK
    lock.write_text("")
    assert chained.append(tmp_path, "gate", {"n": 1}, NOW) is False and len(path.read_bytes().splitlines()) == 1
    assert chained.append(tmp_path, "gate", {"n": 1}, NOW, always=True) is False and len(path.read_bytes().splitlines()) == 2 and lock.exists()
    assert "without a chain value" in next(iter(chained.problems(tmp_path).values()))


def test_a_lock_left_behind_is_taken_over_within_the_wait(tmp_path):
    assert chained.LOCK_STALE < chained.LOCK_WAIT < 15
    lock = tmp_path / chained.LOCK
    lock.write_text("")
    os.utime(lock, (time.time() - 60,) * 2)
    fill(tmp_path, 1)
    assert not lock.exists()


def test_the_hook_programs_write_chained_lines(tmp_path):
    env = {**os.environ, "USERPROFILE": str(tmp_path), "HOME": str(tmp_path)}
    call = {"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_use_id": "t"}
    running = [subprocess.Popen([sys.executable, "-B", str(ROOT / "gate" / name)], stdin=subprocess.PIPE, env=env) for name in ("hook.py", "answers.py") * 4]
    for p in running:
        p.stdin.write(json.dumps({**call, "hook_event_name": "PostToolUse"}).encode())
        p.stdin.close()
    assert [p.wait(60) for p in running] == [0] * 8
    folder = tmp_path / "EverydayAI" / "gate"
    assert chained.problems(folder) == {} and sorted(h["rows"] for h in heads(folder).values()) == [4, 4]


# ---- the report

def test_the_report_does_not_use_answers_from_a_changed_log_and_says_so(tmp_path):
    folder, log = tmp_path / "gate", approvals.ApprovalLog(tmp_path / "a")
    hook.run(json.dumps({"session_id": "s", "tool_name": "Bash", "tool_input": {"command": "git push"}, "tool_use_id": "1", "cwd": "C:\\W\\Demo-Project"}), folder=folder, log=log, now=NOW)
    period = Period(date(2026, 3, 10), date(2026, 3, 10))
    act = tmp_path / "act"
    act.mkdir()
    (act / "ai-activity-2026-03-10.jsonl").write_text('{"x": 1}\n', encoding="utf-8")
    facts = lambda: dict(trust.trust_answer(act, log, period, period.last, folder)[0].facts)           # noqa: E731
    assert prompts.read(folder, Project("C:\\W\\Demo-Project"), period).problem == "" and facts()["Agent gate's logs"] == "intact"
    path = folder / NAME
    path.write_bytes(path.read_bytes().replace(b"git push", b"git pull"))
    assert "changed outside the program" in prompts.read(folder, Project("C:\\W\\Demo-Project"), period).problem
    answer = trust.trust_answer(act, log, period, period.last, folder)[0]
    assert facts()["Agent gate's logs"] == "1 problem(s)" and answer.result == PARTLY and any("agent gate's logs were changed" in x for x in answer.limits)
    other = Period(date(2026, 3, 9), date(2026, 3, 9))
    assert prompts.names_in(folder, other) == set() and prompts.names_in(folder, period) == {NAME}
    path.unlink()
    assert prompts.names_in(folder, period) == {NAME}                                  # gone, but remembered
    assert "Agent gate's logs" not in dict(trust.trust_answer(act, log, period, period.last, tmp_path / "none")[0].facts)
