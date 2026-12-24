"""
Tests for checks/check_browser_extension_audit.py - permission tiers, whitelist,
known-risky names and localized-name resolution, using a fake Chrome profile on disk.
"""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

_spec = importlib.util.spec_from_file_location(
    "check_browser_extension_audit", ROOT / "checks" / "check_browser_extension_audit.py")
be = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(be)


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
