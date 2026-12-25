"""
Tests for checks/check_browser_extension_audit.py - permission tiers, whitelist,
known-risky names and localized-name resolution, using a fake Chrome profile on disk.
"""

import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import review  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "check_browser_extension_audit", ROOT / "checks" / "check_browser_extension_audit.py")
be = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(be)


@pytest.fixture(autouse=True)
def own_list(monkeypatch, tmp_path):
    monkeypatch.setattr(be, "ACCEPTED", tmp_path / "history" / "accepted.json")


@pytest.fixture
def chrome(monkeypatch, tmp_path):
    """Fake %LOCALAPPDATA% with an empty Chrome Default profile; returns an add() helper."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    ext_root = tmp_path / "Google" / "Chrome" / "User Data" / "Default" / "Extensions"
    ext_root.mkdir(parents=True)
    state = {"n": 0}

    def add(name="Some Ext", permissions=(), host_permissions=(), version="1.0.0", locales=None, ext_id=None):
        state["n"] += 1
        ext_id = ext_id or f"ext{state['n']:02d}" + "a" * 28
        vdir = ext_root / ext_id / version
        vdir.mkdir(parents=True)
        (vdir / "manifest.json").write_text(json.dumps({
            "name": name, "version": version,
            "permissions": list(permissions), "host_permissions": list(host_permissions)}))
        for loc, messages in (locales or {}).items():
            (vdir / "_locales" / loc).mkdir(parents=True)
            (vdir / "_locales" / loc / "messages.json").write_text(json.dumps(messages))
        return vdir

    add.root = ext_root
    return add


def cfg(whitelist=()):
    return {"checks": {"browser_extension_audit": {"enabled": True, "severity": "MEDIUM",
                                                    "whitelist": list(whitelist)}}}


class TestRun:
    def test_no_browser_dirs_passes(self, monkeypatch, tmp_path):
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "empty"))
        assert be.run(cfg()).status == "PASS"

    def test_harmless_extension_passes(self, chrome):
        chrome("Dark Reader", permissions=["storage", "tabs"])
        r = be.run(cfg())
        assert r.status == "PASS" and "1 scanned" in r.message

    @pytest.mark.parametrize("perm", ["debugger", "nativeMessaging", "clipboardRead", "proxy", "management"])
    def test_high_risk_permission_fails(self, chrome, perm):
        chrome("Shady Tool", permissions=[perm])
        r = be.run(cfg())
        assert r.status == "FAIL" and any("Shady Tool" in d for d in r.details)

    def test_three_elevated_permissions_fail(self, chrome):
        chrome("Greedy", permissions=["cookies", "history", "webRequestBlocking"])
        assert be.run(cfg()).status == "FAIL"

    def test_one_or_two_elevated_permissions_warn(self, chrome):
        chrome("Mild", permissions=["cookies", "history"])
        assert be.run(cfg()).status == "WARN"

    def test_all_urls_host_permission_counts_as_elevated(self, chrome):
        chrome("Everywhere", permissions=["storage"], host_permissions=["https://*/*"])
        assert be.run(cfg()).status == "WARN"

    def test_info_permissions_alone_do_not_flag(self, chrome):
        chrome("Bookmarker", permissions=["tabs", "bookmarks"])
        assert be.run(cfg()).status == "PASS"

    @pytest.mark.parametrize("name", ["Hola VPN", "Betternet Unlimited", "Touch VPN", "Browsec VPN"])
    def test_known_risky_names_fail(self, chrome, name):
        chrome(name, permissions=["storage"])
        assert be.run(cfg()).status == "FAIL"

    def test_whitelisted_extension_skipped_case_insensitively(self, chrome):
        chrome("Claude", permissions=["debugger", "nativeMessaging"])
        r = be.run(cfg(whitelist=["claude"]))
        assert r.status == "PASS" and any("whitelisted" in d for d in r.details)

    def test_whitelist_ignores_trademark_symbols_and_spacing(self, chrome):
        chrome("Example®  Tool", permissions=["nativeMessaging"])
        assert be.run(cfg(whitelist=["Example Tool"])).status == "PASS"

    def test_normalize_name(self):
        assert be.normalize_name("Example® Tool") == be.normalize_name("example tool")
        assert be.normalize_name("Foo™   Bar") == "foo bar"
        assert be.normalize_name(None) == ""
        assert be.normalize_name("Claude") != be.normalize_name("Claude Evil Clone")

    def test_whitelist_is_exact_not_substring(self, chrome):
        chrome("Claude Evil Clone", permissions=["debugger"])
        assert be.run(cfg(whitelist=["Claude"])).status == "FAIL"

    def test_fail_beats_warn(self, chrome):
        chrome("Mild", permissions=["cookies"])
        chrome("Shady", permissions=["debugger"])
        assert be.run(cfg()).status == "FAIL"

    def test_corrupt_manifest_is_skipped(self, chrome):
        vdir = chrome("Good", permissions=["storage"])
        bad = chrome.root / ("bad" + "b" * 29) / "1.0"
        bad.mkdir(parents=True)
        (bad / "manifest.json").write_text("{not json")
        assert be.run(cfg()).status == "PASS"

    def test_edge_and_brave_profiles_scanned_too(self, monkeypatch, tmp_path):
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
        for base in (("Microsoft", "Edge"), ("BraveSoftware", "Brave-Browser")):
            v = tmp_path.joinpath(*base, "User Data", "Profile 1", "Extensions", "x" * 32, "1.0")
            v.mkdir(parents=True)
            (v / "manifest.json").write_text(json.dumps({"name": "Probe", "permissions": ["proxy"]}))
        r = be.run(cfg())
        assert r.status == "FAIL" and len([d for d in r.details if d.startswith("Scanning")]) == 2


class TestNameResolution:
    def test_localized_name_resolved(self, chrome):
        chrome("__MSG_appName__", locales={"en": {"appName": {"message": "Pretty Name"}}})
        info = be.audit_extension(next(chrome.root.iterdir()), "Chrome", "Default")
        assert info["name"] == "Pretty Name"

    def test_locale_fallback_en_us(self, chrome):
        chrome("__MSG_extName__", locales={"en_US": {"extName": {"message": "US Name"}}})
        info = be.audit_extension(next(chrome.root.iterdir()), "Chrome", "Default")
        assert info["name"] == "US Name"

    def test_unresolvable_name_uses_id_prefix(self, chrome):
        chrome("__MSG_missing__", ext_id="abcdefgh" + "z" * 24)
        info = be.audit_extension(next(chrome.root.iterdir()), "Chrome", "Default")
        assert info["name"] == "[abcdefgh]"

    def test_latest_version_directory_used(self, chrome):
        d = chrome("Old", ext_id="same" + "q" * 28, version="1.0.0")
        new = d.parent / "2.0.0"
        new.mkdir()
        (new / "manifest.json").write_text(json.dumps({"name": "New", "version": "2.0.0", "permissions": []}))
        info = be.audit_extension(d.parent, "Chrome", "Default")
        assert info["name"] == "New" and info["version"] == "2.0.0"

    def test_missing_manifest_returns_none(self, tmp_path):
        (tmp_path / "1.0").mkdir()
        assert be.audit_extension(tmp_path, "Chrome", "Default") is None

    def test_no_version_dirs_returns_none(self, tmp_path):
        assert be.audit_extension(tmp_path, "Chrome", "Default") is None


class TestDisabledExtensions:
    """A switched-off extension cannot act: a note in the details, not a finding."""

    @staticmethod
    def _mark(chrome, ext_id, entry, fname="Secure Preferences"):
        profile = chrome.root.parent
        (profile / fname).write_text(json.dumps({"extensions": {"settings": {ext_id: entry}}}))

    def _vpn(self, chrome):
        chrome(name="Some VPN", permissions=["proxy", "management"], ext_id="vpn" + "a" * 29)
        return "vpn" + "a" * 29

    def test_enabled_high_risk_extension_still_fails(self, chrome):
        self._vpn(chrome)
        assert be.run(cfg()).status == "FAIL"

    @pytest.mark.parametrize("entry", [{"disable_reasons": 1}, {"disable_reasons": [1]}, {"state": 0}])
    def test_a_switched_off_extension_is_a_note(self, chrome, entry):
        ext_id = self._vpn(chrome)
        self._mark(chrome, ext_id, entry)
        r = be.run(cfg())
        assert r.status == "PASS" and any(d.startswith("  [switched off] Some VPN: 2 far-reaching") for d in r.details)

    def test_also_with_one_right_and_without_any(self, chrome):
        chrome("Blocker", host_permissions=["<all_urls>"], ext_id="b" * 32)
        assert be.run(cfg()).status == "WARN"
        self._mark(chrome, "b" * 32, {"state": 0})
        r = be.run(cfg())
        assert r.status == "PASS" and any("Blocker: 1 far-reaching" in d for d in r.details)
        chrome("Plain", ext_id="c" * 32)
        self._mark(chrome, "c" * 32, {"state": 0})
        r = be.run(cfg())
        assert not any("Plain" in d or "[switched off]" in d for d in r.details) and r.status == "WARN"     # nothing to say about Plain; Blocker is on again

    def test_a_finding_says_in_which_browser_it_is(self, chrome):
        chrome("Blocker", host_permissions=["<all_urls>"])
        assert any(d.startswith("[~] 'Blocker' in Chrome/Default has elevated") for d in be.run(cfg()).details)
        chrome("Greedy", permissions=["cookies", "history", "webRequestBlocking"])
        chrome("Shady", permissions=["proxy"])
        found = be.run(cfg()).details
        assert any("'Greedy' in Chrome/Default -- 3" in d for d in found) and any("'Shady' in Chrome/Default -- 1" in d for d in found)

    def test_disabled_known_risky_name_still_fails(self, chrome):
        chrome(name="Hola VPN", permissions=["proxy"], ext_id="bad" + "a" * 29)
        self._mark(chrome, "bad" + "a" * 29, {"disable_reasons": 1})
        assert be.run(cfg()).status == "FAIL"

    def test_state_in_plain_preferences_also_read(self, chrome):
        ext_id = self._vpn(chrome)
        self._mark(chrome, ext_id, {"disable_reasons": 1}, fname="Preferences")
        assert be.run(cfg()).status == "PASS"

    def test_enabled_entry_with_no_reasons_is_not_disabled(self, chrome):
        ext_id = self._vpn(chrome)
        self._mark(chrome, ext_id, {"state": 1, "disable_reasons": 0})
        assert be.run(cfg()).status == "FAIL"

    def test_corrupt_preferences_do_not_hide_findings(self, chrome):
        self._vpn(chrome)
        (chrome.root.parent / "Secure Preferences").write_text("{not json")
        assert be.run(cfg()).status == "FAIL"

    def test_disabled_extension_ids_helper(self, tmp_path):
        (tmp_path / "Secure Preferences").write_text(json.dumps({"extensions": {"settings": {
            "off1": {"disable_reasons": 1}, "on1": {"state": 1}, "off2": {"state": 0}, "junk": 5}}}))
        assert be.disabled_extension_ids(tmp_path) == {"off1", "off2"}

    def test_missing_preferences_files_give_empty_set(self, tmp_path):
        assert be.disabled_extension_ids(tmp_path) == set()


class TestAccept:
    def test_accepted_with_a_reason_and_reported_again_for_one_more_right(self, chrome):
        vdir = chrome("Ad Stop", ["<all_urls>", "tabs"], ext_id="a" * 32)
        assert be.run(cfg()).status == "WARN" and be.review_label() == "Check and accept..."
        item, = be.review_items(cfg())
        assert item.title == "Ad Stop" and ("Where", "Chrome/Default") in item.facts and "Can access content on every website" in item.text and "tabs" not in item.text and not dict(item.facts).get("New rights")
        for empty in ("", "  "):
            with pytest.raises(review.ReviewError, match="reason"):
                be.review_accept(cfg(), item, empty)
        assert be.review_accept(cfg(), item, " my  ad blocker ") and not be.review_accept(cfg(), item, "again")
        r = be.run(cfg())
        assert r.status == "PASS" and "  [accepted] Ad Stop: my ad blocker" in r.details and be.review_label() == "" and be.review_items(cfg()) == []
        (vdir / "manifest.json").write_text(json.dumps({"name": "Ad Stop", "version": "2", "permissions": ["<all_urls>", "cookies"]}))
        r = be.run(cfg())
        assert r.status == "WARN" and "  Ad Stop asks for more than you accepted: cookies" in r.details
        item, = be.review_items(cfg())
        assert dict(item.facts)["New rights"] == "cookies" and be.review_accept(cfg(), item, "ok") and be.run(cfg()).status == "PASS"
        assert json.loads(be.ACCEPTED.read_text(encoding="utf-8"))["accepted"]["a" * 32]["rights"] == ["<all_urls>", "cookies"]

    def test_what_was_accepted_before_stays_accepted(self, chrome):
        vdir = chrome("Ad Stop", ["history"], ext_id="a" * 32)
        be.review_accept(cfg(), be.review_items(cfg())[0], "x")
        (vdir / "manifest.json").write_text(json.dumps({"name": "Ad Stop", "permissions": ["cookies"]}))
        be.review_accept(cfg(), be.review_items(cfg())[0], "x")
        assert be._load()["accepted"]["a" * 32]["rights"] == ["cookies", "history"]

    def test_another_extension_with_the_same_name_is_not_accepted(self, chrome):
        chrome("Ad Stop", ["<all_urls>"], ext_id="a" * 32)
        be.review_accept(cfg(), be.review_items(cfg())[0], "mine")
        chrome("Ad Stop", ["<all_urls>"], ext_id="b" * 32)
        assert be.run(cfg()).status == "WARN" and [i.key for i in be.review_items(cfg())] == ["b" * 32 + "|<all_urls>"]

    def test_a_high_risk_right_can_be_accepted_a_known_risky_name_cannot(self, chrome):
        chrome("Tool", ["nativeMessaging", "clipboardRead"], ext_id="a" * 32)
        assert be.run(cfg()).status == "FAIL"
        item, = be.review_items(cfg())
        assert "nativeMessaging: Can communicate" in item.text and be.review_accept(cfg(), item, "work") and be.run(cfg()).status == "PASS"
        chrome("Hola VPN", ["proxy"], ext_id="c" * 32)
        assert be.run(cfg()).status == "FAIL" and be.review_items(cfg()) == [] and be.review_label() == ""

    def test_one_extension_in_two_browsers_is_one_decision(self, chrome, tmp_path):
        chrome("Ad Stop", ["<all_urls>"], ext_id="a" * 32)
        edge = tmp_path / "Microsoft" / "Edge" / "User Data" / "Profile 1" / "Extensions"
        shutil.copytree(chrome.root, edge)
        item, = be.review_items(cfg())
        assert dict(item.facts)["Where"] == "Chrome/Default, Edge/Profile 1"

    def test_a_damaged_list_accepts_nothing_and_is_not_overwritten(self, chrome):
        chrome("Ad Stop", ["<all_urls>"], ext_id="a" * 32)
        be.ACCEPTED.parent.mkdir()
        for text in ("{", "[]", json.dumps({"accepted": {"a" * 32: {"rights": "all"}}}), json.dumps({"accepted": []}), json.dumps({"accepted": {}, "trusted": []}), json.dumps({"accepted": {}, "trusted": {"x": "y"}})):
            be.ACCEPTED.write_text(text, encoding="utf-8")
            r = be.run(cfg())
            assert r.status == "WARN" and any("cannot be read" in d for d in r.details)
            with pytest.raises(review.ReviewError, match="cannot be read"):
                be.review_accept(cfg(), be.review_items(cfg())[0], "x")
            assert be.ACCEPTED.read_text(encoding="utf-8") == text

    def test_when_it_cannot_be_written_that_is_said(self, chrome, monkeypatch):
        chrome("Ad Stop", ["<all_urls>"])
        item, = be.review_items(cfg())
        monkeypatch.setattr(be.os, "replace", lambda *a: (_ for _ in ()).throw(PermissionError()))
        with pytest.raises(review.ReviewError, match="PermissionError"):
            be.review_accept(cfg(), item, "x")


class TestTrustedName:
    def test_another_extension_with_a_trusted_name_is_judged_as_any_other(self, chrome):
        chrome("Claude", ["debugger"], ext_id="a" * 32)
        r = be.run(cfg(["claude"]))
        assert r.status == "PASS" and "  [whitelisted] Claude" in r.details and be._load()["trusted"] == {"claude": ["a" * 32]}
        before = be.ACCEPTED.stat().st_mtime_ns
        be.run(cfg(["claude"]))
        assert be.ACCEPTED.stat().st_mtime_ns == before                                   # written once
        chrome("Claude", ["debugger"], ext_id="b" * 32)
        r = be.run(cfg(["claude"]))
        assert r.status == "FAIL" and any("another one" in d and "b" * 32 in d for d in r.details) and "  [whitelisted] Claude" in r.details
        assert be.review_accept(cfg(["claude"]), be.review_items(cfg(["claude"]))[0], "from the other store") and be.run(cfg(["claude"])).status == "PASS"
        assert be._load()["trusted"] == {"claude": ["a" * 32]}

    def test_all_that_are_there_at_the_first_look_are_trusted_and_a_name_that_is_added_later_as_well(self, chrome):
        chrome("Claude", ["debugger"], ext_id="a" * 32)
        chrome("Claude", ["debugger"], ext_id="b" * 32)
        chrome("Tool", ["proxy"], ext_id="c" * 32)
        be.run(cfg(["claude"]))
        be.review_accept(cfg(["claude"]), be.review_items(cfg(["claude"]))[0], "mine")
        assert be.run(cfg(["Claude", "tool"])).status == "PASS" and be._load()["trusted"] == {"claude": ["a" * 32, "b" * 32], "tool": ["c" * 32]}
        assert list(be._load()["accepted"]) == ["c" * 32]

    def test_with_a_damaged_list_a_name_is_not_trusted_and_nothing_is_written(self, chrome):
        chrome("Claude", ["debugger"], ext_id="a" * 32)
        be.ACCEPTED.parent.mkdir()
        be.ACCEPTED.write_text("{", encoding="utf-8")
        assert be.run(cfg(["claude"])).status == "FAIL" and be.ACCEPTED.read_text(encoding="utf-8") == "{"

    def test_when_the_numbers_cannot_be_written_that_is_no_all_clear(self, chrome, monkeypatch):
        import process_utils
        chrome("Claude", ["debugger"])
        seen = process_utils.start_looking()
        monkeypatch.setattr(be.os, "replace", lambda *a: (_ for _ in ()).throw(PermissionError()))
        be.run(cfg(["claude"]))
        assert seen == ["the numbers of the trusted extensions could not be written down"]
