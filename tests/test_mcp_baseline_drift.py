"""
Tests for checks/check_mcp_baseline_drift.py and approve_mcp_baseline.py.
Temp-directory fixtures only: no real npm, MCP config, network or machine state is touched.
"""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bd = _load("check_mcp_baseline_drift", ROOT / "checks" / "check_mcp_baseline_drift.py")
approve = _load("approve_mcp_baseline", ROOT / "approve_mcp_baseline.py")

PKG = "@playwright/mcp"
SPEC = "@playwright/mcp@0.0.84"


def lock(pkg_version="0.0.84", pkg_hash="sha512-PKG", deps=None):
    deps = deps if deps is not None else {
        "playwright": ("1.57.0", "sha512-PW", False),
        "playwright-core": ("1.57.0", "sha512-PWC", False),
    }
    packages = {"": {"name": "proj"},
                f"node_modules/{PKG}": {"version": pkg_version, "integrity": pkg_hash}}
    for name, (ver, integ, hook) in deps.items():
        ent = {"version": ver, "integrity": integ}
        if hook:
            ent["hasInstallScript"] = True
        packages[f"node_modules/{name}"] = ent
    return {"lockfileVersion": 3, "packages": packages}


@pytest.fixture
def env(tmp_path):
    """A project folder under a projects root, plus a config pointing only at tmp paths."""
    projects = tmp_path / "projects"
    proj = projects / "010_Playwright_MCP"
    proj.mkdir(parents=True)

    def write_server(args=None, command="npx", lockdata="default"):
        args = args if args is not None else ["-y", SPEC]
        (proj / ".mcp.json").write_text(json.dumps(
            {"mcpServers": {"playwright": {"command": command, "args": args}}}), encoding="utf-8")
        if lockdata == "default":
            lockdata = lock()
        if lockdata is not None:
            (proj / "package-lock.json").write_text(json.dumps(lockdata), encoding="utf-8")

    config = {
        "checks": {"mcp_baseline_drift": {"enabled": True, "severity": "HIGH"}},
        "approved_mcp_packages": [PKG],
        "mcp_paths": [],
        "mcp_project_roots": [str(projects)],
        "mcp_install_search_dirs": [],
        "mcp_baseline_path": str(tmp_path / "baseline" / "mcp_baseline.json"),
    }
    write_server()

    class Env:
        pass
    e = Env()
    e.config, e.proj, e.write_server, e.tmp = config, proj, write_server, tmp_path

    def approve_now():
        baseline, _ = bd.build_baseline(config)
        bd.write_baseline(config, baseline)
    e.approve = approve_now
    return e


def run(e):
    return bd.run(e.config)


def text(result):
    return "\n".join(result.details) + "\n" + result.message


class TestPass:
    def test_matches_baseline_passes(self, env):
        env.approve()
        r = run(env)
        assert r.status == "PASS", text(r)
        assert r.check_id == "mcp_baseline_drift"
        assert r.severity == "HIGH"

    def test_no_mcp_servers_passes(self, env):
        (env.proj / ".mcp.json").unlink()
        assert run(env).status == "PASS"

    def test_non_npm_server_ignored(self, env):
        env.write_server(args=["server.js"], command="node")
        assert run(env).status == "PASS"

    def test_windows_cmd_launcher_is_recognised(self, env):
        env.write_server(command="cmd", args=["/c", "npx", "-y", SPEC])
        env.approve()
        assert run(env).status == "PASS"

    def test_check_never_creates_baseline(self, env):
        run(env)
        assert not Path(env.config["mcp_baseline_path"]).exists()


class TestMissingBaseline:
    def test_missing_baseline_warns_with_instruction(self, env):
        r = run(env)
        assert r.status == "WARN"
        assert "approve_mcp_baseline.py" in text(r)


class TestDrift:
    def test_changed_version_warns(self, env):
        env.approve()
        env.write_server(args=["-y", "@playwright/mcp@0.0.85"], lockdata=lock(pkg_version="0.0.85"))
        r = run(env)
        assert r.status == "WARN"
        assert "version changed 0.0.84 -> 0.0.85" in text(r)

    def test_new_dependency_warns(self, env):
        env.approve()
        deps = {"playwright": ("1.57.0", "sha512-PW", False),
                "playwright-core": ("1.57.0", "sha512-PWC", False),
                "evil-helper": ("1.0.0", "sha512-EVIL", False)}
        env.write_server(lockdata=lock(deps=deps))
        r = run(env)
        assert r.status == "WARN"
        assert "new dependency evil-helper@1.0.0" in text(r)

    def test_new_dependency_with_install_script_is_named(self, env):
        env.approve()
        deps = {"playwright": ("1.57.0", "sha512-PW", False),
                "playwright-core": ("1.57.0", "sha512-PWC", False),
                "sneaky": ("2.0.0", "sha512-S", True)}
        env.write_server(lockdata=lock(deps=deps))
        r = run(env)
        assert r.status == "WARN"
        assert "sneaky@2.0.0 [has an install script]" in text(r)

    def test_changed_dependency_version_warns(self, env):
        env.approve()
        deps = {"playwright": ("1.58.0", "sha512-PW2", False),
                "playwright-core": ("1.57.0", "sha512-PWC", False)}
        env.write_server(lockdata=lock(deps=deps))
        r = run(env)
        assert r.status == "WARN"
        assert "dependency playwright changed 1.57.0 -> 1.58.0" in text(r)

    def test_removed_dependency_warns(self, env):
        env.approve()
        env.write_server(lockdata=lock(deps={"playwright": ("1.57.0", "sha512-PW", False)}))
        r = run(env)
        assert r.status == "WARN"
        assert "dependency playwright-core removed" in text(r)

    def test_changed_config_entry_warns(self, env):
        env.approve()
        env.write_server(args=["-y", SPEC, "--headless"])
        r = run(env)
        assert r.status == "WARN"
        assert "config entry changed" in text(r)

    def test_server_not_in_baseline_warns(self, env):
        env.approve()
        other = env.tmp / "projects" / "011_Other"
        other.mkdir()
        (other / ".mcp.json").write_text(json.dumps(
            {"mcpServers": {"pw": {"command": "npx", "args": ["-y", SPEC]}}}), encoding="utf-8")
        (other / "package-lock.json").write_text(json.dumps(lock()), encoding="utf-8")
        r = run(env)
        assert r.status == "WARN"
        assert "not in the approved baseline" in text(r)

    def test_baselined_server_removed_warns(self, env):
        env.approve()
        (env.proj / ".mcp.json").unlink()
        r = run(env)
        assert r.status == "WARN"
        assert "no longer a tracked" in text(r)

    def test_pinned_spec_vs_lockfile_mismatch_warns(self, env):
        env.write_server(lockdata=lock(pkg_version="0.0.99"))
        r = run(env)
        assert r.status == "WARN"
        assert "differs from pinned" in text(r)


class TestTamper:
    def test_same_version_different_package_hash_fails(self, env):
        env.approve()
        env.write_server(lockdata=lock(pkg_hash="sha512-TAMPERED"))
        r = run(env)
        assert r.status == "FAIL"
        assert "integrity hash changed" in text(r)
        assert r.remediation

    def test_same_version_different_dependency_hash_fails(self, env):
        env.approve()
        deps = {"playwright": ("1.57.0", "sha512-TAMPERED", False),
                "playwright-core": ("1.57.0", "sha512-PWC", False)}
        env.write_server(lockdata=lock(deps=deps))
        r = run(env)
        assert r.status == "FAIL"
        assert "dependency playwright@1.57.0 integrity hash changed" in text(r)

    def test_fail_has_warning_symbol_detail_line(self, env):
        env.approve()
        env.write_server(lockdata=lock(pkg_hash="sha512-TAMPERED"))
        assert any(d.startswith("⚠") for d in run(env).details)


class TestLookalikes:
    @pytest.mark.parametrize("spec", [
        "playwright-mcp@1.0.0",
        "@executeautomation/playwright-mcp-server@1.0.6",
        "@mcp-world/playwright-mcp@1.0.0",
        "@mcpflow.io/mcp-playwright-mcp-@1.0.0",
        "@playwright/mcp-extra@1.0.0",
        "playwright-mcp",
    ])
    def test_lookalike_names_fail(self, env, spec):
        env.write_server(args=["-y", spec], lockdata=None)
        r = run(env)
        assert r.status == "FAIL"
        assert "Lookalike package" in text(r)

    def test_lookalike_fails_even_with_valid_baseline_for_official(self, env):
        env.approve()
        (env.tmp / "projects" / "099_Fake").mkdir()
        (env.tmp / "projects" / "099_Fake" / ".mcp.json").write_text(json.dumps(
            {"mcpServers": {"x": {"command": "npx", "args": ["-y", "playwright-mcp@1.0.0"]}}}), encoding="utf-8")
        assert run(env).status == "FAIL"

    def test_official_name_is_not_a_lookalike(self, env):
        env.approve()
        assert "Lookalike" not in text(run(env))

    def test_name_match_is_case_insensitive(self, env):
        env.write_server(args=["-y", "@Playwright/MCP@0.0.84"])
        env.approve()
        assert run(env).status == "PASS"

    def test_other_unapproved_package_warns_not_fails(self, env):
        env.write_server(args=["-y", "@modelcontextprotocol/server-memory@1.0.0"], lockdata=None)
        r = run(env)
        assert r.status == "WARN"
        assert "not on the approved list" in text(r)


class TestUnpinned:
    @pytest.mark.parametrize("spec", [
        "@playwright/mcp@latest", "@playwright/mcp", "@playwright/mcp@^0.0.84",
        "@playwright/mcp@~0.0.84", "@playwright/mcp@>=0.0.84", "@playwright/mcp@0.0.x",
    ])
    def test_unpinned_warns(self, env, spec):
        env.write_server(args=["-y", spec])
        r = run(env)
        assert r.status == "WARN"
        assert "Unpinned" in text(r)

    def test_unpinned_is_never_baselined(self, env):
        env.write_server(args=["-y", "@playwright/mcp@latest"])
        baseline, skipped = bd.build_baseline(env.config)
        assert baseline["servers"] == {}
        assert skipped


class TestHelpers:
    @pytest.mark.parametrize("spec,expected", [
        ("@playwright/mcp@0.0.84", ("@playwright/mcp", "0.0.84")),
        ("playwright-mcp", ("playwright-mcp", None)),
        ("", ("", None)),
    ])
    def test_parse(self, spec, expected):
        assert bd.parse_pkg_spec(spec) == expected

    @pytest.mark.parametrize("spec,pinned", [
        ("a@1.2.3", True), ("a@1.2.3-alpha.4", True), ("a@latest", False),
        ("a@^1.2.3", False), ("a@1", False), ("a", False),
    ])
    def test_is_pinned(self, spec, pinned):
        assert bd.is_pinned(spec) is pinned

    def test_global_mcp_paths_are_scanned(self, env):
        (env.proj / ".mcp.json").unlink()
        cfg_file = env.tmp / "claude_desktop_config.json"
        cfg_file.write_text(json.dumps(
            {"mcpServers": {"g": {"command": "npx", "args": ["-y", "playwright-mcp@1.0.0"]}}}), encoding="utf-8")
        env.config["mcp_paths"] = [str(cfg_file)]
        assert run(env).status == "FAIL"

    def test_installed_node_modules_fallback_without_lockfile(self, env):
        (env.proj / "package-lock.json").unlink()
        nm = env.proj / "node_modules"
        (nm / "@playwright" / "mcp").mkdir(parents=True)
        (nm / "@playwright" / "mcp" / "package.json").write_text(json.dumps(
            {"name": PKG, "version": "0.0.84", "dependencies": {"playwright": "1.57.0"}}), encoding="utf-8")
        (nm / "playwright").mkdir()
        (nm / "playwright" / "package.json").write_text(json.dumps(
            {"name": "playwright", "version": "1.57.0"}), encoding="utf-8")
        env.approve()
        assert run(env).status == "PASS"
        (nm / "playwright" / "package.json").write_text(json.dumps(
            {"name": "playwright", "version": "1.58.0"}), encoding="utf-8")
        r = run(env)
        assert r.status == "WARN"
        assert "dependency playwright changed 1.57.0 -> 1.58.0" in text(r)

    def test_unreadable_baseline_warns(self, env):
        path = Path(env.config["mcp_baseline_path"])
        path.parent.mkdir(parents=True)
        path.write_text("{not json", encoding="utf-8")
        assert run(env).status == "WARN"


class TestApproveScript:
    def _config_file(self, env):
        p = env.tmp / "cfg.json"
        p.write_text(json.dumps(env.config), encoding="utf-8")
        return str(p)

    def test_dry_run_writes_nothing(self, env, capsys):
        assert approve.main(["--config", self._config_file(env), "--dry-run"]) == 0
        assert not Path(env.config["mcp_baseline_path"]).exists()
        assert "playwright" in capsys.readouterr().out

    def test_yes_writes_baseline_that_then_passes(self, env):
        assert approve.main(["--config", self._config_file(env), "--yes"]) == 0
        data = json.loads(Path(env.config["mcp_baseline_path"]).read_text(encoding="utf-8"))
        assert data["servers"]["010_Playwright_MCP:playwright"]["version"] == "0.0.84"
        assert run(env).status == "PASS"

    def test_declined_prompt_writes_nothing(self, env, monkeypatch):
        monkeypatch.setattr("builtins.input", lambda *_: "n")
        assert approve.main(["--config", self._config_file(env)]) == 1
        assert not Path(env.config["mcp_baseline_path"]).exists()

    def test_reapprove_after_upgrade_clears_warning(self, env):
        env.approve()
        env.write_server(args=["-y", "@playwright/mcp@0.0.85"], lockdata=lock(pkg_version="0.0.85"))
        assert run(env).status == "WARN"
        assert approve.main(["--config", self._config_file(env), "--yes"]) == 0
        assert run(env).status == "PASS"

    def test_nothing_to_approve_exits_1(self, env):
        env.write_server(args=["-y", "@playwright/mcp@latest"])
        assert approve.main(["--config", self._config_file(env), "--yes"]) == 1
        assert not Path(env.config["mcp_baseline_path"]).exists()


class TestRepoWiring:
    CONFIG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))

    def test_config_lists_check_and_approved_packages(self):
        assert self.CONFIG["approved_mcp_packages"] == ["@playwright/mcp"]
        entry = self.CONFIG["checks"]["mcp_baseline_drift"]
        assert entry["enabled"] is True and entry["severity"] == "HIGH"

    def test_baseline_folder_is_git_ignored(self):
        lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        assert "baseline/" in [ln.strip() for ln in lines]

    def test_readme_states_pinned_version_assumption(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        assert "static, exact version" in readme
