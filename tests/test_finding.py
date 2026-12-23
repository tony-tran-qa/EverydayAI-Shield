"""Findings as data (finding.py): they must say exactly what the text says."""
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))

import finding                                              # noqa: E402
import history                                              # noqa: E402
from engine import CheckResult                              # noqa: E402

_spec = importlib.util.spec_from_file_location("check_mcp_injection_exposure", ROOT / "checks" / "check_mcp_injection_exposure.py")
mcp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mcp)


def result(status="FAIL", details=(), message="2 problems", findings=()):
    return CheckResult("c", status, "HIGH", message, details=list(details), findings=list(findings))


def test_an_issue_is_an_ordinary_string_that_carries_its_target():
    i = finding.Issue("server 'x' is on", "mcp_server", name="x")
    assert i == "server 'x' is on" and {i: 1}["server 'x' is on"] == 1 and json.dumps([i]) == '["server \'x\' is on"]'
    assert i.startswith("server") and f"[!] {i}" == "[!] server 'x' is on" and (i.kind, i.target) == ("mcp_server", {"name": "x"})


def test_findings_taken_from_text_are_the_ones_the_history_records():
    r = result(details=["[!] one", "a note", "[~] two"])
    assert finding.attach(r) is True
    assert [(f.status, f.text, f.severity, f.kind) for f in r.findings] == [("FAIL", "[!] one", "HIGH", ""), ("WARN", "[~] two", "HIGH", "")]
    assert {(f.status, f.text) for f in r.findings} == set(history.findings(r).values()) and not r.findings[0].has_target
    quiet = result("PASS")
    assert finding.attach(quiet) and quiet.findings == []
    plain = result()
    assert finding.attach(plain) and [f.text for f in plain.findings] == ["2 problems"]


def test_supplied_findings_are_kept_when_they_match_and_replaced_by_the_text_when_they_do_not():
    issues = [finding.Issue("one", "thing", name="1")]
    good = result(details=["[!] one"], findings=finding.from_issues("c", "FAIL", "HIGH", issues, "[!] "))
    assert finding.attach(good) is True and good.findings[0].target == {"name": "1"} and good.findings[0].has_target
    bad = result(details=["[!] one", "[!] two"], findings=finding.from_issues("c", "FAIL", "HIGH", issues, "[!] "))
    assert finding.attach(bad) is False and [f.text for f in bad.findings] == ["[!] one", "[!] two"]


def test_the_id_is_stable_when_a_process_id_changes_and_differs_between_checks_status_and_text():
    def fid(text="[!] x pid 12", check="c", status="FAIL"):
        return finding.Finding(check, status, "HIGH", text).id
    assert fid() == fid("[!] x pid 99") and len(fid()) == 12
    assert len({fid(), fid(check="d"), fid(status="WARN"), fid("[!] y")}) == 4


def test_mcp_findings_name_the_exact_entry_and_the_text_is_unchanged(tmp_path):
    ext = tmp_path / "ext"
    ext.mkdir()
    (ext / "windows-mcp.json").write_text('{"isEnabled": true}', encoding="utf-8")
    manual = tmp_path / "manual.json"
    manual.write_text(json.dumps({"mcpServers": {"filesystem": {"command": "npx"}}}), encoding="utf-8")
    code = tmp_path / "claude.json"
    code.write_text(json.dumps({"mcpServers": {"powershell": {"command": "pwsh"}}}), encoding="utf-8")
    allow = tmp_path / "settings.json"
    allow.write_text(json.dumps({"permissions": {"allow": ["mcp__filesystem__write"]}}), encoding="utf-8")
    config = {"mcp_paths": [str(manual)], "checks": {"mcp_injection_exposure": {
        "extension_settings_dir": str(ext), "claude_code_config": str(code), "claude_code_settings": str(allow),
        "high_privilege_patterns": ["windows-mcp", "filesystem", "powershell"]}}}
    r = mcp.run(config)
    assert finding.attach(r) is True and [f.text for f in r.findings] == [d for d in r.details if d.startswith("\u26a0")]
    assert [(f.kind, f.target) for f in r.findings] == [
        ("mcp_server", {"client": "claude_desktop_extension", "name": "windows-mcp", "file": str(ext / "windows-mcp.json")}),
        ("mcp_server", {"client": "manual", "name": "filesystem", "file": str(manual)}),
        ("mcp_server", {"client": "claude_code", "name": "powershell", "scope": "user scope", "file": str(code)}),
        ("allow_rule", {"client": "claude_code", "rule": "mcp__filesystem__write", "file": str(allow)})]
    assert r.details[-4] == "\u26a0 Claude Desktop extension 'windows-mcp' is ENABLED (high-privilege: 'windows-mcp')"


def test_supplied_text_is_normalised_like_the_history_and_a_kind_without_a_target_is_not_a_target():
    line = "one   two " + "x" * 400
    [f] = finding.from_issues("c", "FAIL", "HIGH", [finding.Issue(line, "thing")], "[!] ")
    r = result(details=["[!] " + line], findings=[f])
    assert finding.attach(r) is True and len(f.text) == 300 and f.text.startswith("[!] one two x") and not f.has_target
