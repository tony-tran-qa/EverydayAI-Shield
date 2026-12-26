"""The settings files of AI tools: copies, what got lost and putting only that back."""
import json

import pytest

import review
import tool_settings as ts
from checks import check_ai_tool_settings as ck
from undo.store import Store, UndoError

A, B = {"command": "node", "args": ["a.js"]}, {"command": "python", "args": ["b.py", "--api-key", "k"], "env": {"TOKEN": "very-secret"}}


@pytest.fixture
def pc(tmp_path, monkeypatch):
    class Pc:
        env = {"USERPROFILE": str(tmp_path), "APPDATA": str(tmp_path / "Roaming")}
        config = {"mcp_paths": [r"%APPDATA%\Claude\claude_desktop_config.json", r"%USERPROFILE%\.cursor\mcp.json"], "checks": {}}
        file = tmp_path / "Roaming" / "Claude" / "claude_desktop_config.json"

        def put(self, **settings):
            self.file.write_text(json.dumps(settings), encoding="utf-8")

        def now(self):
            return json.loads(self.file.read_text(encoding="utf-8"))

        def run(self):
            return ck.run(self.config)
    box = Pc()
    box.file.parent.mkdir(parents=True)
    for name, value in box.env.items():
        monkeypatch.setenv(name, value)
    box.keep = Store(tmp_path / "kept")
    monkeypatch.setattr(ts, "store", lambda: box.keep)
    return box


def test_no_file_is_nothing_to_do(pc):
    assert pc.run().status == "SKIP" and pc.run().status == "SKIP"


def test_what_the_tool_writes_for_itself_is_kept_and_not_reported(pc):
    pc.put(mcpServers={"a": A}, theme="dark")
    r = pc.run()
    assert r.status == "PASS" and r.message == "The settings of your AI tools are as they were (1 file(s), with copies)"
    pc.put(mcpServers={"a": A}, theme="light", more=[1])
    r = pc.run()
    assert r.status == "PASS" and "copies: 2" in "".join(r.details)


def test_a_new_entry_is_kept_from_then_on(pc):
    pc.put(mcpServers={"a": A})
    pc.run()
    pc.put(mcpServers={"a": A, "b": B})
    r = pc.run()
    assert r.status == "PASS" and any("kept from now on: b" in d for d in r.details) and not any("from now on" in d for d in pc.run().details)
    pc.put(mcpServers={"a": A})
    assert "Claude/claude_desktop_config.json: b is gone from mcpServers" in pc.run().details[0]


def test_a_file_that_comes_later_is_taken_as_it_is(pc):
    pc.run()
    pc.put(mcpServers={"a": A})
    assert pc.run().status == "PASS"
    pc.file.unlink()
    assert "a is gone" in pc.run().details[0]


def lost(pc):
    """An update wrote the file new: one server gone, one changed, and other settings of its own."""
    pc.put(mcpServers={"a": A, "b": B}, permissions={"allow": ["x"]}, theme="dark")
    pc.run()
    pc.put(mcpServers={"a": {**A, "args": ["other.js"]}, "c": A}, theme="light")


def test_only_what_is_lost_is_put_back(pc):
    lost(pc)
    r = pc.run()
    assert r.status == "WARN" and r.message == "3 setting(s) of an AI tool are gone or changed" and [d[:4] for d in r.details[:3]] == ["[!] ", "[!] ", "[~] "]
    item, = ck.review_items(pc.config)
    assert item.title.endswith("2 gone, 1 changed") and "very-secret" not in item.text and "--api-key ***" in item.text and "+ server a: node other.js" in item.text and "- server a: node a.js" in item.text and 'permissions, allow: ["x"]' in item.text
    assert ck.review_refuse(pc.config, item, "") is True
    assert pc.now() == {"mcpServers": {"a": A, "c": A, "b": B}, "theme": "light", "permissions": {"allow": ["x"]}}
    assert pc.run().status == "PASS" and ck.review_items(pc.config) == []
    kept = [json.loads(pc.keep.get(pc.keep.load(pc.file.parent, n).files[pc.file.name].sha)) for n in pc.keep.names(pc.file.parent)]
    assert any("other.js" in json.dumps(k) for k in kept)                                            # what it held before is not lost either


def test_it_is_fine_is_how_it_should_be_from_then_on(pc):
    lost(pc)
    item, = ck.review_items(pc.config)
    assert ck.review_accept(pc.config, item, "") is True and pc.run().status == "PASS" and "b" not in pc.now()["mcpServers"]


def test_accepting_that_the_file_is_gone(pc):
    pc.put(mcpServers={"a": A})
    pc.run()
    pc.file.unlink()
    item, = ck.review_items(pc.config)
    assert ck.review_accept(pc.config, item, "") and pc.run().status == "SKIP"


def test_a_file_that_was_changed_while_the_window_was_open_is_left_alone(pc):
    lost(pc)
    item, = ck.review_items(pc.config)
    pc.put(theme="other")
    with pytest.raises(review.ReviewError, match="changed again"):
        ck.review_refuse(pc.config, item, "")
    assert pc.now() == {"theme": "other"}


@pytest.mark.parametrize("broken", ["{", "[1]", ""])
def test_a_broken_file_gets_all_of_its_content_back(pc, broken):
    pc.put(mcpServers={"b": B}, theme="dark")
    pc.run()
    pc.file.write_text(broken)
    assert "cannot be read any more" in pc.run().details[0]
    item, = ck.review_items(pc.config)
    assert "whole file" in item.refuse and ck.review_refuse(pc.config, item, "") and pc.now() == {"mcpServers": {"b": B}, "theme": "dark"} and pc.run().status == "PASS"


def test_a_file_that_was_broken_from_the_start(pc):
    pc.file.write_text("{")
    assert pc.run().status == "PASS"
    pc.put(mcpServers={"a": A})
    assert pc.run().status == "PASS"
    pc.put()
    assert pc.run().status == "WARN"


def test_what_cannot_be_kept_is_an_error(pc, monkeypatch):
    pc.put(mcpServers={"a": A})
    monkeypatch.setattr(pc.keep, "take", lambda *a, **k: (_ for _ in ()).throw(UndoError("the copies cannot be written")))
    r = pc.run()
    assert r.status == "ERROR" and "cannot be written" in r.details[0]
    with pytest.raises(review.ReviewError, match="cannot be written"):
        ck.review_items(pc.config)
    monkeypatch.setattr(pc.keep, "take", lambda *a, **k: (_ for _ in ()).throw(OSError()))
    assert "could not be read (OSError)" in pc.run().details[0]


def test_what_was_not_shown_cannot_be_decided(pc):
    ck._shown.clear()
    for decide in (ck.review_accept, ck.review_refuse):
        with pytest.raises(review.ReviewError, match="not shown"):
            decide(pc.config, review.Item("x", "", (), ""), "")


def test_the_copies_stay_small(pc, monkeypatch):
    pc.put(mcpServers={"a": A})
    pc.config = {**pc.config, "checks": {"ai_tool_settings": {"keep_days": "x"}}}
    assert "not tidied" in pc.run().details[0]
    seen = []
    pc.config = {**pc.config, "checks": {}}
    monkeypatch.setattr(pc.keep, "tidy", lambda *a: seen.append(a))
    pc.run()
    assert seen == [(90, 20)]


def test_a_long_key_in_a_hook_is_not_shown():
    assert "***" in ts.shown(("hooks", "x"), ["run", "abcdefghijklmnopqrstuvwxyz0123456789"]) and "abcdefgh" not in ts.shown(("hooks", "x"), ["run", "abcdefghijklmnopqrstuvwxyz0123456789"])
