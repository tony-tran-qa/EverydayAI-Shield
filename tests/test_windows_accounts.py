"""checks/check_windows_accounts.py: a new account or a new administrator is reported once somebody made it, and accepted with a reason."""
import importlib.util
import json
import os
from pathlib import Path

import pytest

import review

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_windows_accounts", ROOT / "checks" / "check_windows_accounts.py")
ck = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ck)

ME, ADMIN, BUILTIN = "1001", "S-1-5-21-1-1001", "S-1-5-21-1-500"


@pytest.fixture
def pc(monkeypatch, tmp_path):
    """A PC with one user who is an administrator, and the built-in one, which is switched off."""
    class Pc:
        users = {ME: ("anna", True), "500": ("Administrator", False)}
        groups = {ck.GROUPS["admin"]: {ADMIN: "anna", BUILTIN: "Administrator"}, ck.GROUPS["remote"]: {}}
        state = tmp_path / "history" / "windows_accounts.json"
    box = Pc()
    box.users, box.groups = dict(Pc.users), {k: dict(v) for k, v in Pc.groups.items()}
    monkeypatch.setattr(ck, "STATE", box.state)
    monkeypatch.setattr(ck, "on_windows", lambda: True)
    monkeypatch.setattr(ck, "_read_users", lambda: box.users)
    monkeypatch.setattr(ck, "_read_group", lambda number: box.groups[number])
    return box


def test_the_first_look_writes_down_who_is_there_and_lists_them(pc):
    r = ck.run({})
    assert r.status == "PASS" and r.severity == "HIGH" and "This is the first look" in r.details[0] and "1 account(s)" in r.message
    assert r.details[1:4] == ["Accounts that are switched on: anna", "Administrators: Administrator, anna", "Remote Desktop: none"]
    assert set(json.loads(pc.state.read_text(encoding="utf-8"))["known"]) == {f"user|{ME}", f"admin|{ADMIN}", f"admin|{BUILTIN}"}
    before = pc.state.stat().st_mtime_ns
    r = ck.run({"checks": {ck.CHECK_ID: {"severity": "LOW"}}})
    assert r.status == "PASS" and r.severity == "LOW" and "first look" not in str(r.details) and pc.state.stat().st_mtime_ns == before and ck.review_label() == "" and ck.review_items({}) == []


def test_a_new_account_is_a_warning_and_a_new_administrator_a_fail(pc):
    ck.run({})
    pc.users["1002"] = ("helper", True)
    r = ck.run({})
    assert r.status == "WARN" and r.message == "1 new way(s) to sign in to this PC" and r.details[0] == "[~] New Windows account: helper" and ck.review_label() == "Check and accept..."
    pc.groups[ck.GROUPS["remote"]]["S-1-5-21-1-1002"] = "helper"
    pc.groups[ck.GROUPS["admin"]]["S-1-5-21-1-1002"] = "helper"
    r = ck.run({})
    assert r.status == "FAIL" and r.message == "New administrator: helper" and "disconnect" in r.remediation
    assert r.details[:3] == ["[!] New administrator: helper", "[~] May sign in by Remote Desktop: helper", "[~] New Windows account: helper"]
    assert [i.title.split(":")[0] for i in ck.review_items({})] == ["New administrator", "May sign in by Remote Desktop", "New Windows account"]


def test_an_account_that_is_switched_off_counts_when_it_is_switched_on(pc):
    ck.run({})
    pc.users["1002"] = ("guest", False)
    assert ck.run({}).status == "PASS"
    pc.users["500"] = ("Administrator", True)
    r = ck.run({})
    assert r.status == "WARN" and r.details[0].endswith("Administrator")


def test_accepted_with_a_reason_and_new_again_after_it_was_gone(pc):
    ck.run({})
    pc.groups[ck.GROUPS["admin"]]["S-1-5-21-1-1002"] = "helper"
    ck.run({})
    item, = ck.review_items({})
    assert ("Number", "S-1-5-21-1-1002") in item.facts and "also Shield" in item.text
    for empty in ("", " \n"):
        with pytest.raises(review.ReviewError, match="reason"):
            ck.review_accept({}, item, empty)
    assert ck.review_accept({}, item, " my  backup tool ") and not ck.review_accept({}, item, "again")
    r = ck.run({})
    assert r.status == "PASS" and "accepted: helper (new administrator): my backup tool" in r.details and not any("there at the first look" in d for d in r.details)
    del pc.groups[ck.GROUPS["admin"]]["S-1-5-21-1-1002"]
    assert ck.run({}).status == "PASS"
    pc.groups[ck.GROUPS["admin"]]["S-1-5-21-1-1002"] = "helper"
    assert ck.run({}).status == "FAIL"


def test_the_same_name_with_another_number_is_another_account(pc):
    ck.run({})
    pc.groups[ck.GROUPS["admin"]] = {BUILTIN: "Administrator", "S-1-5-21-1-1009": "anna"}
    assert ck.run({}).status == "FAIL"


@pytest.mark.parametrize("text", ["{", "[]", '{"known": {}}', '{"known": []}', '{"known": {"admin|x": "y"}}', "{}"])
def test_a_damaged_list_is_an_error_and_is_not_replaced(pc, text):
    pc.state.parent.mkdir()
    pc.state.write_text(text, encoding="utf-8")
    r = ck.run({})
    assert r.status == "ERROR" and "windows_accounts.json" in r.message and pc.state.read_text(encoding="utf-8") == text and ck.review_label() == ""
    with pytest.raises(review.ReviewError, match="cannot be read"):
        ck.review_items({})


def test_no_answer_is_an_error_and_writes_nothing(pc, monkeypatch):
    pc.groups[ck.GROUPS["admin"]] = {}
    r = ck.run({})
    assert r.status == "ERROR" and "no administrator" in r.message and not pc.state.exists()
    pc.groups[ck.GROUPS["admin"]] = {ADMIN: "anna"}
    ck.run({})
    monkeypatch.setattr(ck, "_read_users", lambda: (_ for _ in ()).throw(PermissionError("closed")))
    before = pc.state.read_text(encoding="utf-8")
    assert ck.run({}).status == "ERROR" and pc.state.read_text(encoding="utf-8") == before
    with pytest.raises(review.ReviewError, match="could not be read"):
        ck.review_items({})


def test_accepting_without_a_list_or_without_a_place_to_write(pc, monkeypatch):
    item = review.Item("user|1", "t", (("Name", "n"),), "x")
    assert ck.review_accept({}, item, "x") is False and not pc.state.exists()
    ck.run({})
    monkeypatch.setattr(ck.os, "replace", lambda *a: (_ for _ in ()).throw(PermissionError()))
    with pytest.raises(review.ReviewError, match="PermissionError"):
        ck.review_accept({}, item, "x")


def test_elsewhere_it_is_skipped(monkeypatch):
    monkeypatch.setattr(ck, "on_windows", lambda: False)
    assert ck.run({}).status == "SKIP"


@pytest.mark.skipif(os.name != "nt", reason="only Windows")
def test_reading_this_windows():
    users, admins = ck._read_users(), ck._read_group(ck.GROUPS["admin"])
    assert "500" in users and all(isinstance(on, bool) and name for name, on in users.values())
    assert admins and all(sid.startswith("S-1-") and name and "\\" not in name for sid, name in admins.items()) and any(sid.endswith("-500") for sid in admins)
    assert isinstance(ck._read_group(ck.GROUPS["remote"]), dict) and ck._read_group("S-1-5-32-999") == {}
