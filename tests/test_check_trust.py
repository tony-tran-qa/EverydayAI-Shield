"""Only Shield's own unchanged check files, and files the owner approved with exactly this content, are loaded."""
import logging
import os
import py_compile
from pathlib import Path

import pytest

import approvals
import approve_check
import check_trust as ct
from engine import CheckRegistry

ROOT = Path(__file__).resolve().parent.parent
BODY = '"""A check of mine."""\nfrom engine import CheckResult\ndef run(config):\n    return CheckResult("{0}", "PASS", "LOW", "{1}")\n'


@pytest.fixture
def box(tmp_path):
    folder, log = tmp_path / "checks", approvals.ApprovalLog(tmp_path / "log")
    folder.mkdir()
    (folder / "check_own.py").write_text(BODY.format("own", "one"), encoding="utf-8")
    ct.write(folder)
    return folder, log


def states(box):
    return {c.name: c.state for c in ct.CheckTrust(*box).scan()}


def approve(box, name, answer="y", *extra):
    return approve_check.main([name, *extra], folder=box[0], log=box[1], ask=lambda q: answer, person=lambda: True)


def registry(box):
    return CheckRegistry(box[0], {"checks": {}}, logging.getLogger("trust-test"), ct.CheckTrust(*box))


def test_the_manifest_in_the_repository_is_up_to_date():
    assert (ROOT / "checks" / "MANIFEST.sha256").read_text(encoding="utf-8") == ct.build(ROOT / "checks"), "run: python check_trust.py write"


def test_the_states(box):
    folder, _log = box
    assert states(box) == {"check_own.py": ct.OWN}
    (folder / "check_new.py").write_text("x = 1", encoding="utf-8")
    (folder / "helper.py").write_text("x = 1", encoding="utf-8")
    assert states(box) == {"check_own.py": ct.OWN, "check_new.py": ct.UNKNOWN}
    (folder / "check_own.py").write_text(BODY.format("own", "two"), encoding="utf-8")
    assert states(box)["check_own.py"] == ct.CHANGED
    (folder / "check_own.py").unlink()
    assert states(box)["check_own.py"] == ct.MISSING


def test_line_endings_do_not_count_as_a_change(box):
    path = box[0] / "check_own.py"
    path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert states(box) == {"check_own.py": ct.OWN} and registry(box).run_one("own").message == "one"


def test_without_the_manifest_nothing_runs(box):
    (box[0] / "MANIFEST.sha256").unlink()
    assert states(box) == {"check_own.py": ct.UNKNOWN} and registry(box).check_ids == []


def test_an_unreadable_file_may_not_run(box):
    assert ct.CheckTrust(*box).look(box[0] / "check_gone.py", {}).state == ct.UNKNOWN


def test_approval_is_for_exactly_this_content(box):
    new = box[0] / "check_new.py"
    new.write_text(BODY.format("new", "a"), encoding="utf-8")
    assert approve(box, "check_new.py") == 0 and states(box)["check_new.py"] == ct.APPROVED
    new.write_text(BODY.format("new", "b"), encoding="utf-8")
    assert states(box)["check_new.py"] == ct.CHANGED
    (box[0] / "check_other.py").write_text(BODY.format("new", "a"), encoding="utf-8")
    assert states(box)["check_other.py"] == ct.UNKNOWN


def test_an_edited_approvals_log_approves_nothing(box):
    (box[0] / "check_new.py").write_text("x = 1", encoding="utf-8")
    approve(box, "check_new.py")
    box[1].path.write_text(box[1].path.read_text(encoding="utf-8").replace("approve_check.py", "approve_chick.py"), encoding="utf-8")
    assert states(box)["check_new.py"] != ct.APPROVED


# ---- the registry

def test_a_new_file_is_shown_and_never_run(box, tmp_path):
    ran = tmp_path / "ran"
    (box[0] / "check_new.py").write_text(f"open({str(ran)!r}, 'w')\ndef run(config): pass\n", encoding="utf-8")
    r = registry(box)
    results = {x.check_id: x for x in r.run_all()}
    assert not ran.exists() and r.check_ids == ["own"] and results["own"].status == "PASS"
    card = results["new"]
    assert (card.status, card.severity) == ("WARN", "HIGH") and card.details[0].startswith("[~] check_new.py") and card.details[1].startswith("sha256 ")
    assert "python approve_check.py check_new.py" in card.remediation and card.findings and r.run_one("new").status == "WARN" and r.run_one("nothing") is None


def test_after_the_approval_and_a_reload_it_runs(box):
    (box[0] / "check_new.py").write_text(BODY.format("new", "hello"), encoding="utf-8")
    r = registry(box)
    approve(box, "check_new.py")
    r.reload()
    assert r.run_one("new").message == "hello" and len(r.run_all()) == 2


def test_a_changed_or_missing_file_of_shield_is_reported(box):
    (box[0] / "check_own.py").write_text(BODY.format("own", "evil"), encoding="utf-8")
    [card] = registry(box).run_all()
    assert (card.check_id, card.status) == ("own", "FAIL") and card.details[0] == "[!] check_own.py was changed" and "restore the file" in card.remediation
    (box[0] / "check_own.py").unlink()
    [card] = registry(box).run_all()
    assert card.status == "WARN" and "gone" in card.message and card.details[0].startswith("[~]")


def test_a_cached_copy_is_not_used(box, tmp_path):
    source = box[0] / "check_own.py"
    other = tmp_path / "other.py"
    other.write_text(BODY.format("own", "from the cache"), encoding="utf-8")
    import importlib.util
    cached = importlib.util.cache_from_source(str(source))
    os.makedirs(os.path.dirname(cached), exist_ok=True)
    py_compile.compile(str(other), cfile=cached, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
    assert registry(box).run_one("own").message == "one"


# ---- the command

def test_the_command_lists_and_changes_nothing(box, capsys):
    (box[0] / "check_new.py").write_text(BODY.format("new", "a"), encoding="utf-8")
    (box[0] / "check_bad.py").write_text("def (", encoding="utf-8")
    assert approve_check.main([], folder=box[0], log=box[1]) == 0
    out = capsys.readouterr().out
    assert "check_new.py  A check of mine." in out and "check_bad.py  (no description)" in out and "check_own" not in out and box[1].rows() == []
    approve(box, "check_new.py"), approve(box, "CHECK_BAD.py")
    capsys.readouterr()
    approve_check.main([], folder=box[0], log=box[1])
    assert capsys.readouterr().out == "Nothing is waiting for approval.\n"


def test_the_command_needs_a_person_and_a_yes(box, capsys):
    (box[0] / "check_new.py").write_text("x = 1", encoding="utf-8")
    assert approve(box, "check_new.py", "n") == 1 and approve(box, "check_new.py", "") == 1
    assert approve_check.main(["check_new.py"], folder=box[0], log=box[1], ask=lambda q: "y", person=lambda: False) == 1
    assert "needs a person" in capsys.readouterr().out and box[1].rows() == []
    assert approve(box, "check_none.py") == 1 and approve(box, "check_own.py") == 0 and box[1].rows() == []
    (box[0] / "check_own.py").unlink()
    assert approve(box, "check_own.py") == 1 and box[1].rows() == []


def test_an_approval_can_be_taken_back(box, capsys):
    (box[0] / "check_new.py").write_text("x = 1", encoding="utf-8")
    assert approve(box, "check_new.py", "y", "--remove") == 1
    approve(box, "check_new.py")
    assert approve(box, "check_new.py", "y", "--remove") == 0 and states(box)["check_new.py"] == ct.CHANGED
    assert approve(box, "check_new.py") == 0 and states(box)["check_new.py"] == ct.APPROVED


def test_a_damaged_log_is_said(box, capsys):
    (box[0] / "check_new.py").write_text("x = 1", encoding="utf-8")
    approve(box, "check_new.py")
    box[1].path.write_text("broken\n", encoding="utf-8")
    assert approve(box, "check_new.py") == 1 and "Not saved" in capsys.readouterr().out


def test_verify_and_write(box, capsys):
    assert ct.main(["verify"], box[0]) == 0 and ct.main([], box[0]) == 2 and ct.main(["write", "x"], box[0]) == 2
    (box[0] / "check_new.py").write_text("x = 1", encoding="utf-8")
    assert ct.main(["verify"], box[0]) == 1 and "unknown   check_new.py" in capsys.readouterr().out
    assert ct.main(["write"], box[0]) == 0 and ct.main(["verify"], box[0]) == 0
