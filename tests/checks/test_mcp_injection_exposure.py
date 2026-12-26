"""
Tests for checks/check_mcp_injection_exposure.py. Uses fake config files in
tmp_path - never reads the real Claude Desktop / Claude Code settings.
Expectation under test: high-privilege MCP servers OFF -> PASS, ON -> FAIL.
"""

import json

import pytest
from tests.support import load_check


mie = load_check("mcp_injection_exposure")


@pytest.fixture
def env(tmp_path):
    """Isolated fake machine: returns (config, paths) with nothing configured."""
    ext_dir = tmp_path / "Claude Extensions Settings"
    ext_dir.mkdir()
    paths = {
        "ext_dir": ext_dir,
        "desktop_cfg": tmp_path / "claude_desktop_config.json",
        "cc_config": tmp_path / ".claude.json",
        "cc_settings": tmp_path / "settings.json",
    }
    config = {
        "mcp_paths": [str(paths["desktop_cfg"])],
        "checks": {"mcp_injection_exposure": {
            "enabled": True, "severity": "HIGH",
            "extension_settings_dir": str(ext_dir),
            "claude_code_config": str(paths["cc_config"]),
            "claude_code_settings": str(paths["cc_settings"]),
        }},
    }
    return config, paths


def write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def ext(paths, ext_id, enabled):
    write(paths["ext_dir"] / f"{ext_id}.json", {"isEnabled": enabled, "userConfig": {}})


# --- Expected state: OFF -> PASS ---------------------------------------------

class TestExpectedOff:
    def test_nothing_configured_passes(self, env):
        config, _ = env
        assert mie.run(config).status == "PASS"

    def test_windows_mcp_disabled_passes(self, env):
        config, paths = env
        ext(paths, "ant.dir.cursortouch.windows-mcp", False)
        ext(paths, "ant.dir.ant.anthropic.filesystem", False)
        r = mie.run(config)
        assert r.status == "PASS"
        assert any("disabled [high-privilege]" in d for d in r.details)

    def test_backup_file_ignored(self, env):
        """*.json.backup must not count as live state."""
        config, paths = env
        write(paths["ext_dir"] / "ant.dir.ant.anthropic.filesystem.json.backup",
              {"isEnabled": True})
        assert mie.run(config).status == "PASS"

    def test_low_privilege_extension_enabled_passes(self, env):
        config, paths = env
        ext(paths, "ant.dir.example.weather", True)
        assert mie.run(config).status == "PASS"


# --- Deviation: ON -> FAIL ---------------------------------------------------

class TestEnabledFails:
    def test_windows_mcp_enabled_fails(self, env):
        config, paths = env
        ext(paths, "ant.dir.cursortouch.windows-mcp", True)
        r = mie.run(config)
        assert r.status == "FAIL"
        assert "windows-mcp" in r.message
        assert "Settings > Plugins" in r.remediation

    def test_filesystem_extension_enabled_fails(self, env):
        config, paths = env
        ext(paths, "ant.dir.ant.anthropic.filesystem", True)
        assert mie.run(config).status == "FAIL"

    def test_manual_desktop_config_server_fails(self, env):
        config, paths = env
        write(paths["desktop_cfg"], {"mcpServers": {"files": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem", "C:\\Work"]}}})
        r = mie.run(config)
        assert r.status == "FAIL"
        assert "always on" in r.message

    def test_claude_code_user_scope_server_fails(self, env):
        config, paths = env
        write(paths["cc_config"], {"mcpServers": {"win": {"command": "uvx", "args": ["windows-mcp"]}}})
        assert mie.run(config).status == "FAIL"

    def test_claude_code_project_server_fails(self, env):
        config, paths = env
        write(paths["cc_config"], {"projects": {"C:/proj": {
            "mcpServers": {"desktop-commander": {"command": "npx", "args": []}}}}})
        assert mie.run(config).status == "FAIL"

    def test_claude_code_project_server_disabled_passes(self, env):
        config, paths = env
        write(paths["cc_config"], {"projects": {"C:/proj": {
            "mcpServers": {"desktop-commander": {"command": "npx", "args": []}},
            "disabledMcpServers": ["desktop-commander"]}}})
        assert mie.run(config).status == "PASS"

    def test_auto_approve_rule_fails(self, env):
        config, paths = env
        write(paths["cc_settings"], {"permissions": {"allow": ["mcp__windows-mcp__PowerShell"]}})
        r = mie.run(config)
        assert r.status == "FAIL"
        assert "auto-approves" in r.message

    def test_auto_approve_low_priv_server_passes(self, env):
        config, paths = env
        write(paths["cc_settings"], {"permissions": {"allow": ["mcp__github__get_issue", "Bash(npm test)"]}})
        assert mie.run(config).status == "PASS"

    def test_multiple_issues_counted(self, env):
        config, paths = env
        ext(paths, "ant.dir.cursortouch.windows-mcp", True)
        ext(paths, "ant.dir.ant.anthropic.filesystem", True)
        assert mie.run(config).message.startswith("2 ")


# --- Robustness --------------------------------------------------------------

class TestRobustness:
    def test_corrupt_extension_file_does_not_crash(self, env):
        config, paths = env
        (paths["ext_dir"] / "broken.json").write_text("{not json", encoding="utf-8")
        r = mie.run(config)
        assert r.status == "PASS"
        assert any("could not parse" in d for d in r.details)

    def test_utf8_bom_config_parsed(self, env):
        config, paths = env
        (paths["ext_dir"] / "ant.dir.cursortouch.windows-mcp.json").write_bytes(
            b"\xef\xbb\xbf" + json.dumps({"isEnabled": True}).encode())
        assert mie.run(config).status == "FAIL"

    def test_custom_patterns_from_config(self, env):
        config, paths = env
        config["checks"]["mcp_injection_exposure"]["high_privilege_patterns"] = ["weather"]
        ext(paths, "ant.dir.example.weather", True)
        assert mie.run(config).status == "FAIL"

    def test_shield_name_not_matched_as_shell(self):
        assert mie.matches_high_priv("everydayai-shield", mie.DEFAULT_PATTERNS) is None


# --- Accepted risks (WARN-RISK) ----------------------------------------------

FINDING = ("Claude Desktop extension 'ant.dir.x.windows-mcp' is ENABLED "
           "(high-privilege: 'windows-mcp')")


def accept(config, paths, finding=FINDING, expires="2999-01-01"):
    f = paths["ext_dir"].parent / "accepted_risks.json"
    write(f, {"accepted": [{"check": "mcp_injection_exposure",
                            "finding": finding, "expires": expires}]})
    config["checks"]["mcp_injection_exposure"]["accepted_risks_file"] = str(f)
    return f


def test_accepted_finding_is_warn_risk(env):
    config, paths = env
    ext(paths, "ant.dir.x.windows-mcp", True)
    accept(config, paths)
    assert mie.run(config).status == "WARN-RISK"


def test_second_server_is_fail(env):
    config, paths = env
    ext(paths, "ant.dir.x.windows-mcp", True)
    ext(paths, "ant.dir.y.filesystem", True)
    accept(config, paths)
    result = mie.run(config)
    assert result.status == "FAIL"
    assert "filesystem" in result.message


def test_expired_acceptance_is_fail(env):
    config, paths = env
    ext(paths, "ant.dir.x.windows-mcp", True)
    accept(config, paths, expires="2000-01-01")
    assert mie.run(config).status == "FAIL"


def test_unreadable_acceptance_file_is_fail(env):
    config, paths = env
    ext(paths, "ant.dir.x.windows-mcp", True)
    accept(config, paths).write_text("{not json", encoding="utf-8")
    assert mie.run(config).status == "FAIL"


def test_no_acceptance_file_is_fail(env):
    config, paths = env
    ext(paths, "ant.dir.x.windows-mcp", True)
    config["checks"]["mcp_injection_exposure"]["accepted_risks_file"] = "nope/none.json"
    assert mie.run(config).status == "FAIL"


def test_auto_approval_cannot_be_accepted():
    issue = "Claude Code auto-approves 'mcp__windows-mcp__x' - no human approval"
    ok, still_open, _ = mie.split_accepted(
        [issue], {issue: mie.date(2999, 1, 1)}, mie.date(2026, 1, 1))
    assert not ok and still_open == [issue]


# ---- what is shown and what counts

def test_the_command_the_parameters_and_the_address_are_all_looked_at():
    for cfg in ({"command": "powershell"}, {"args": ["x", "powershell"]}, {"url": "http://powershell"}, {"command": None, "args": None, "url": None}):
        assert (mie.matches_high_priv(mie._server_text("n", cfg), ["PowerShell"]) == "PowerShell") is ("powershell" in str(cfg))
    assert mie.matches_high_priv(mie._server_text("powershell", {}), ["powershell"])


def test_empty_entries_in_the_settings_are_no_error(tmp_path):
    path = tmp_path / "c.json"
    write(path, {"mcpServers": None, "projects": {"P": None, "Q": {"mcpServers": None, "disabledMcpServers": None}, "R": {"mcpServers": {"notes": None}}}})
    assert mie.scan_claude_code_config(path, ["powershell"]) == ([], ["Claude Code: 1 MCP server(s) configured across scopes"])


def test_a_rule_names_its_server_also_without_a_tool(tmp_path):
    path = tmp_path / "s.json"
    write(path, {"permissions": {"allow": ["mcp__powershell", "mcp__notes__powershell", "Bash(powershell)", "mcp__my_powershell__run"]}})
    assert [i.split("'")[1] for i in mie.scan_claude_code_allow_rules(path, ["powershell"])[0]] == ["mcp__powershell", "mcp__my_powershell__run"]


def test_a_file_that_cannot_be_read_is_never_a_pass(tmp_path, monkeypatch):
    missed = []
    monkeypatch.setattr(mie, "could_not_look", missed.append)
    folder = tmp_path / "ext"
    folder.mkdir()
    for path in (folder / "a.json", tmp_path / "b.json"):
        path.write_text("{", encoding="utf-8")
    mie.scan_desktop_extensions(folder, []), mie.scan_mcp_server_files([str(tmp_path / "b.json")], []), mie.scan_claude_code_config(tmp_path / "b.json", []), mie.scan_claude_code_allow_rules(tmp_path / "b.json", [])
    assert len(missed) == 4
