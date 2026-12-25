"""Commands of an AI tool against the approvals log. Made-up logs in a temporary folder; nothing here reads this PC's own records."""
import hashlib
import importlib.util
import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

import approvals
import review
from own_signature import book as bk
from tests import signing_stand_in as hand

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_command_approvals", ROOT / "checks" / "check_command_approvals.py")
ck = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ck)
NOON = datetime(2026, 5, 20, 12).astimezone()
WHO = "# who: My chat | why: tidy up\n"
DELETE = "Remove-Item C:\\Work\\old -Recurse"


@pytest.fixture
def pc(tmp_path, monkeypatch):
    class Pc:
        now, folder, n = NOON, tmp_path / "log", 0

        def ran(self, text, at=0.0, source="ps7", actor="claude dsk", pid=0, **more):
            """`at`: minutes after noon."""
            self.n += 1
            when = NOON + timedelta(minutes=at)
            row = {"record_id": f"r{self.n}", "ts": when.isoformat(), "source": source, "tool_type": "x", "actor": actor, "parent": "", "command": text,
                   "command_sha1": hashlib.sha1(text.encode()).hexdigest(), "truncated": 0, "pid": pid or 1000 + self.n, **more}
            self.folder.mkdir(exist_ok=True)
            with open(self.folder / f"ai-activity-{when:%Y-%m-%d}.jsonl", "a", encoding="utf-8") as fh:
                fh.write(json.dumps(row) + "\n")

        def yes(self, covers, at=0.0, hours=1.0, **more):
            self.now, back = NOON + timedelta(minutes=at), self.now
            number = self.log.give("do it", covers, "here", hours, **more)["id"]
            self.now = back
            return number

        def run(self, at=60.0, **more):
            self.now = NOON + timedelta(minutes=at)
            return ck.run({"checks": {"command_approvals": {"activity_dir": str(self.folder), **more}}})

        def items(self):
            return ck.review_items({"checks": {"ai_activity_chain": {"activity_dir": str(self.folder)}}})
    box = Pc()
    box.log = approvals.ApprovalLog(tmp_path / "home" / "approvals", clock=lambda: box.now)
    monkeypatch.setattr(ck, "_now", lambda: box.now)
    monkeypatch.setattr(ck, "_log", lambda: box.log)
    monkeypatch.setattr(ck, "KNOWN", tmp_path / "history" / "known.json")
    monkeypatch.setattr(ck, "SINCE", tmp_path / "history" / "since.json")
    monkeypatch.setattr(ck, "_cache", {})
    ck._since(NOON - timedelta(days=9))
    return box


def test_no_log_is_a_skip(pc):
    assert pc.run().status == "SKIP"
    pc.folder.mkdir()
    assert pc.run().status == "SKIP" and ck.run({}).status == "SKIP"


def test_nothing_needed_one(pc):
    pc.ran(WHO + "Get-Date"), pc.ran("Get-Item x")
    r = pc.run()
    assert (r.status, r.severity, r.message) == ("PASS", "MEDIUM", "No command of an AI tool needed your approval")
    assert r.details == ["2 command(s) of AI tools on this PC in the last 24 hours, since 2026-05-11 12:00 at the earliest", "who gave them, in their own words: My chat (1), not said (1)",
                         "Work in a vendor's cloud leaves no record on this PC and is not counted."]


def test_a_command_with_a_valid_number_is_in_order(pc):
    n = pc.yes(["delete"])
    pc.ran(f"# approval {n}\n{WHO}{DELETE}", 5)
    r = pc.run()
    assert (r.status, r.message) == ("PASS", "Every command that needed your approval has one") and "1 needed your approval; 1 have a valid one (1 reported)" in r.details


@pytest.mark.parametrize("line, why", [("", "no approval number"), ("# approval A-0009\n", "unknown number"), ("# approval A-0001\n", "expired")])
def test_a_command_without_a_valid_one_is_named_and_its_text_is_not_shown(pc, line, why):
    pc.yes(["delete"], hours=0.05)
    pc.ran(line + WHO + DELETE, 5)
    r = pc.run()
    assert (r.status, r.message) == ("WARN", "1 command(s) of an AI tool needed your approval and have none")
    assert r.details[0] == f"[~] 2026-05-20 12:05 Delete a whole folder: {why}. It says it is from My chat" and "Work\\old" not in repr(r) and "tidy up" not in repr(r)
    item, = pc.items()
    assert item.text == line + WHO + DELETE and item.title == f"Delete a whole folder: {why}" and dict(item.facts)["Who, by its own word"] == "My chat"


def test_an_approval_for_something_else_does_not_count(pc):
    n = pc.yes(["push"])
    pc.ran(f"# approval {n}\n{DELETE}\ngit push", 5)
    r = pc.run()
    assert r.details[0] == "[~] 2026-05-20 12:05 Delete a whole folder, Publish to a remote repository: does not cover this. It does not say who gave it"


def test_what_you_know_about_is_not_shown_again_and_the_next_one_is(pc):
    pc.ran(DELETE, 5)
    pc.run()
    item, = pc.items()
    with pytest.raises(review.ReviewError):
        ck.review_accept({}, item, " ")
    assert ck.review_accept({}, item, "my own clean-up")
    r = pc.run()
    assert r.status == "PASS" and "1 without one, and you know about it" in r.details and pc.items() == []
    pc.ran(DELETE, 15)
    assert pc.run().status == "WARN" and len(pc.items()) == 1


def test_the_records_of_one_process_are_one_command(pc):
    n = pc.yes(["delete"])
    pc.ran(f"pwsh -Command {DELETE}", 5, "proc", pid=7), pc.ran(f"# approval {n}\n{WHO}{DELETE}", 5.1, pid=7), pc.ran(f"pwsh -Command {DELETE}", 5.2, "sysmon", pid=7)
    r = pc.run()
    assert r.status == "PASS" and r.details[0].startswith("1 command(s)") and "My chat (1)" in r.details[1]
    pc.ran("git push", 20, "proc", pid=8), pc.ran("Get-Date", 20.1, pid=8)
    assert pc.run().details[0].startswith("[~] 2026-05-20 12:20 Publish")
    pc.ran(DELETE, 30, pid=7)                                                                      # the number of the process is used again later
    assert pc.run().details[1].startswith("[~] 2026-05-20 12:30")


def test_the_same_text_at_once_is_one_command_also_without_a_process_number(pc):
    pc.ran(DELETE, 5, pid=None), pc.ran(DELETE, 10, "proc", pid=None)
    assert pc.run().message.startswith("1 ")
    pc.ran(DELETE, 10.1, pid=None)
    assert pc.run().message.startswith("2 ")


def test_only_what_an_ai_tool_did_on_this_pc_counts(pc):
    pc.ran(DELETE, actor="unknown"), pc.ran(DELETE, actor=""), pc.ran(DELETE, source="reported", actor="claude-cld"), pc.ran(DELETE, source="mcpstate")
    r = pc.run()
    assert r.status == "PASS" and r.details[0].startswith("0 command(s)") and len(r.details) == 2


def test_only_the_last_hours_and_nothing_from_before_the_first_look(pc):
    pc.ran(DELETE, 0)
    assert pc.run(24 * 60).status == "WARN" and pc.run(24 * 60 + 1).status == "PASS" and pc.run(90, hours=1).status == "PASS"
    ck.SINCE.write_text("{", encoding="utf-8")
    r = pc.run(1)
    assert r.status == "PASS" and "since 2026-05-20 12:01 at the earliest" in r.details[0]
    pc.ran(DELETE + " -Force", 1)
    assert pc.run(5).message.startswith("1 ")


def test_an_approval_that_was_signed_is_named_as_such(pc):
    n = pc.yes(["delete"])
    book = bk.Book(pc.log.folder.parent / "signatures", hand.StandIn())
    book.new_key()
    import signed_approvals
    signed_approvals.sign(pc.log, book, signed_approvals.digests(pc.log.rows()))
    pc.ran(f"# approval {n}\n{DELETE}", 5)
    assert "1 needed your approval; 1 have a valid one (1 signed)" in pc.run().details


def test_a_changed_approvals_log_proves_nothing(pc):
    n = pc.yes(["delete"])
    pc.ran(f"# approval {n}\n{DELETE}", 5)
    pc.log.path.write_bytes(pc.log.path.read_bytes().replace(b"do it", b"do all"))
    r = pc.run()
    assert r.status == "ERROR" and r.details[0].startswith("the approvals log: ") and len(pc.items()) == 1


def test_what_cannot_be_read_is_an_error(pc, monkeypatch):
    pc.ran(DELETE)
    ck.KNOWN.write_text("[", encoding="utf-8")
    assert pc.run().status == "ERROR"
    ck.KNOWN.unlink()
    with monkeypatch.context() as m:
        m.setattr(ck, "_cache", {})
        m.setattr(ck, "DayFileSource", lambda *a, **k: type("S", (), {"problem": "day.jsonl not readable: X", "records": lambda self: []})())
        assert pc.run().details == ["day.jsonl not readable: X"] and ck._cache == {}
    monkeypatch.setattr(ck, "_rows", lambda folder: ([], "day.jsonl not readable: PermissionError"))
    r = pc.run()
    assert r.status == "ERROR" and "PermissionError" in r.details[0]

    def no(_f):
        raise OSError
    monkeypatch.setattr(ck, "_rows", no)
    assert pc.run().status == "ERROR"
    with pytest.raises(review.ReviewError):
        pc.items()


def test_the_log_is_read_again_only_when_it_changed(pc, monkeypatch):
    pc.ran(DELETE)
    pc.run()
    real, asked = ck.DayFileSource, []
    monkeypatch.setattr(ck, "DayFileSource", lambda *a, **k: asked.append(1) or real(*a, **k))
    assert pc.run().status == "WARN" and asked == []
    pc.ran(DELETE, 20)
    assert pc.run().message.startswith("2 ") and asked == [1]


def test_a_long_list_is_cut(pc):
    for n in range(14):
        pc.ran(DELETE + f" -x{n}", n)
        if n == 11:
            assert not any("more" in d for d in pc.run().details)
    r = pc.run()
    assert sum(d.startswith("[~]") for d in r.details) == 12 and "... and 2 more" in r.details and len(pc.items()) == 14


def test_the_days_before_and_after_midnight_are_both_read(pc):
    pc.ran(DELETE, 0), pc.ran(DELETE, 13 * 60), pc.ran(DELETE, -24 * 60)
    assert pc.run(14 * 60).message.startswith("2 ")
    pc.ran(DELETE, 60)                                                                             # collected late, into the older file
    assert pc.run(14 * 60).message.startswith("3 ")
