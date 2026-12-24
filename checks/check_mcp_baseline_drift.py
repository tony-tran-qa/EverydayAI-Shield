"""
Check: mcp_baseline_drift
Lookalike-package protection and dependency-drift tracking for npm-based MCP servers.

What it does (no network calls, ever - everything is read from local files):
  * Finds npm-launched MCP servers (npx/bunx) in the configured MCP config files and in
    project-scoped .mcp.json files one level under each "mcp_project_roots" folder.
  * FAIL  if an npm MCP server uses a package that is not on the approved list
          (lookalikes such as an unscoped playwright-mcp or a repackaged fork are named as such).
  * FAIL  if an approved package keeps the same name@version but its integrity hash changed
          (tampered or republished artifact).
  * WARN  on any dependency drift: new / changed / removed dependency, or a dependency whose
          hash changed at the same version (an install script is named in the detail line).
  * WARN  on other drift versus the approved baseline: changed version, changed config entry,
          or a server missing from the baseline.
  * WARN  on servers launched with @latest or a version range (cannot be baselined).

The baseline (baseline/mcp_baseline.json, git-ignored) is NEVER created or changed by this
check. Only `python approve_mcp_baseline.py` writes it, when you run it explicitly.

Expectation: each approved server is pinned to a static, exact version
(for example @playwright/mcp@x.y.z) installed from a committed lockfile.
"""

import json
import os
import re
from datetime import datetime
from pathlib import Path

from engine import CheckResult
from process_utils import could_not_look

CHECK_ID = "mcp_baseline_drift"
DEFAULT_APPROVED = ["@playwright/mcp"]
DEFAULT_PROJECT_ROOTS = [r"C:\TNY\A02_TECH_DOCS\TD-02_Claude_Projects"]
LOOKALIKE_KEYWORD = "playwright"
LAUNCHERS = ("npx", "bunx")
EXACT_VERSION = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$")
INSTALL_HOOKS = ("preinstall", "install", "postinstall")
BASE_DIR = Path(__file__).resolve().parent.parent
SCHEMA = 1


# --- spec parsing ------------------------------------------------------------

def parse_pkg_spec(spec: str):
    """'@scope/name@1.2.3' -> ('@scope/name', '1.2.3'); 'name' -> ('name', None)."""
    spec = (spec or "").strip().strip("'\"")
    idx = spec.rfind("@")
    if idx > 0:
        return spec[:idx].lower(), spec[idx + 1:] or None
    return spec.lower(), None


def is_pinned(spec: str) -> bool:
    """True only for an exact version. @latest, tags and ranges (^1, ~1.2, >=1, 1.x) are unpinned."""
    _, version = parse_pkg_spec(spec)
    return bool(version) and bool(EXACT_VERSION.match(version))


def launched_spec(cmd: str, args: list):
    """Package spec an npx/bunx-style launcher fetches, or None (also handles `cmd /c npx ...`)."""
    tokens = [os.path.basename(str(cmd))] + [str(a) for a in (args or [])]
    tokens = [re.sub(r"\.(cmd|exe|bat)$", "", t.lower()) if i == 0 else t for i, t in enumerate(tokens)]
    for i, tok in enumerate(tokens):
        base = re.sub(r"\.(cmd|exe|bat)$", "", os.path.basename(tok).lower())
        if base in LAUNCHERS:
            for a in tokens[i + 1:]:
                if not a.startswith("-"):
                    return a
            return None
    return None


def expand(p: str) -> Path:
    return Path(os.path.expandvars(p))


# --- discovering servers -----------------------------------------------------

def _read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def collect_servers(config: dict):
    """Return (servers, notes). A server is {key, name, source, project_dir, command, args}."""
    servers, notes, seen = [], [], {}

    def add(path: Path, origin: str, project_dir):
        data = _read_json(path)
        if not isinstance(data, dict):
            notes.append(f"Could not read MCP config: {path}")
            could_not_look(f"the MCP servers in {path.name}: it cannot be read")
            return
        notes.append(f"MCP config scanned: {path}")
        for name, cfg in (data.get("mcpServers") or {}).items():
            if not isinstance(cfg, dict):
                continue
            key = f"{origin}:{name}"
            seen[key] = seen.get(key, 0) + 1
            if seen[key] > 1:
                key = f"{key}#{seen[key]}"
            servers.append({
                "key": key, "name": name, "source": str(path), "project_dir": project_dir,
                "command": str(cfg.get("command", "")),
                "args": [str(a) for a in (cfg.get("args") or [])],
            })

    for tmpl in config.get("mcp_paths", []):
        p = expand(tmpl)
        if p.is_file():
            add(p, "global", None)

    for root_tmpl in config.get("mcp_project_roots", DEFAULT_PROJECT_ROOTS):
        root = expand(root_tmpl)
        if not root.is_dir():
            continue
        for child in sorted(root.iterdir()):
            mcp = child / ".mcp.json"
            if child.is_dir() and mcp.is_file():
                add(mcp, child.name, child)
    return servers, notes


# --- resolving installed / locked packages -----------------------------------

def search_node_modules(config: dict, project_dir):
    dirs = []
    if project_dir:
        dirs.append(Path(project_dir) / "node_modules")
    if "mcp_install_search_dirs" in config:
        dirs += [expand(d) for d in config["mcp_install_search_dirs"]]
    else:
        dirs += [expand(r"%APPDATA%\npm\node_modules"), expand(r"%USERPROFILE%\.npm-global\lib\node_modules")]
        local = os.environ.get("LOCALAPPDATA")
        if local:
            dirs += sorted(Path(local, "npm-cache", "_npx").glob("*/node_modules"))
    return dirs


def _lock_packages(lock):
    """Flatten a lockfile v2/v3 'packages' map to {path: {name, version, integrity, install}} (prod only)."""
    out = {}
    for key, ent in ((lock or {}).get("packages") or {}).items():
        if not key or not isinstance(ent, dict) or ent.get("dev") or ent.get("link"):
            continue
        path = key[len("node_modules/"):] if key.startswith("node_modules/") else key
        out[path] = {
            "name": key.rsplit("node_modules/", 1)[-1],
            "version": str(ent.get("version", "")),
            "integrity": str(ent.get("integrity", "")),
            "install": bool(ent.get("hasInstallScript")),
        }
    return out


def _has_install_hook(pkg_json) -> bool:
    scripts = (pkg_json or {}).get("scripts") or {}
    return any(h in scripts for h in INSTALL_HOOKS)


def resolve_package(name: str, version, project_dir, config: dict):
    """Find name's exact version, integrity, install-script flag and dependency list locally."""
    node_modules = search_node_modules(config, project_dir)
    lock_files = []
    if project_dir:
        lock_files.append(Path(project_dir) / "package-lock.json")
    lock_files += [nm / ".package-lock.json" for nm in node_modules]

    mismatch = None
    for lp in lock_files:
        pk = _lock_packages(_read_json(lp))
        ent = pk.get(name)
        if not ent:
            continue
        deps = {p: {"version": e["version"], "integrity": e["integrity"], "install_script": e["install"]}
                for p, e in pk.items() if p != name and not p.startswith(name + "/node_modules/")}
        found = {"version": ent["version"], "integrity": ent["integrity"], "install_script": ent["install"],
                 "dependencies": deps, "source": str(lp)}
        if not version or ent["version"] == version:
            return found
        mismatch = mismatch or dict(found, spec_mismatch=True)
    if mismatch:
        return mismatch

    for nm in node_modules:
        pj = _read_json(nm / Path(*name.split("/")) / "package.json")
        if not pj or (version and pj.get("version") != version and not mismatch):
            if pj:
                mismatch = dict(version=str(pj.get("version", "")), integrity="",
                                install_script=_has_install_hook(pj), dependencies={},
                                source=str(nm), spec_mismatch=True)
            continue
        deps = {}
        for dep in sorted((pj.get("dependencies") or {})):
            dpj = _read_json(nm / Path(*dep.split("/")) / "package.json") or {}
            deps[dep] = {"version": str(dpj.get("version", pj["dependencies"][dep])), "integrity": "",
                         "install_script": _has_install_hook(dpj)}
        return {"version": str(pj.get("version", "")), "integrity": "", "install_script": _has_install_hook(pj),
                "dependencies": deps, "source": str(nm)}
    return mismatch


def snapshot(server: dict, spec: str, config: dict) -> dict:
    name, version = parse_pkg_spec(spec)
    res = resolve_package(name, version, server["project_dir"], config)
    return {
        "package": name,
        "spec": spec,
        "version": res["version"] if res else (version or ""),
        "integrity": res["integrity"] if res else "",
        "install_script": bool(res and res["install_script"]),
        "dependencies": res["dependencies"] if res else {},
        "resolved": bool(res),
        "spec_mismatch": bool(res and res.get("spec_mismatch")),
        "command": server["command"],
        "args": [name if a == spec else a for a in server["args"]],
    }


# --- baseline file -----------------------------------------------------------

def baseline_path(config: dict) -> Path:
    custom = config.get("mcp_baseline_path")
    return expand(custom) if custom else BASE_DIR / "baseline" / "mcp_baseline.json"


def approved_set(config: dict) -> set:
    return {a.lower() for a in config.get("approved_mcp_packages", DEFAULT_APPROVED)}


def evaluate(config: dict):
    """Classify current servers. Returns (tracked_snapshots, fails, warns, details, skipped)."""
    approved = approved_set(config)
    servers, notes = collect_servers(config)
    tracked, fails, warns, skipped = {}, [], [], []
    details = list(notes)
    for s in servers:
        spec = launched_spec(s["command"], s["args"])
        if not spec:
            continue
        name, _ = parse_pkg_spec(spec)
        label = f"{s['key']} ({spec})"
        if name not in approved:
            if LOOKALIKE_KEYWORD in name:
                fails.append(f"Lookalike package '{name}' in MCP server {label} - only "
                             f"{', '.join(sorted(approved))} is approved")
            else:
                fails.append(f"Package '{name}' in MCP server {label} is not on the approved list "
                             f"({', '.join(sorted(approved))})")
            skipped.append(f"{label}: package not approved")
            continue
        if not is_pinned(spec):
            warns.append(f"Unpinned MCP server {label} - cannot be baselined; pin an exact version")
            skipped.append(f"{label}: not pinned to an exact version")
            continue
        snap = snapshot(s, spec, config)
        if snap["spec_mismatch"]:
            warns.append(f"{label}: locked/installed version {snap['version']} differs from pinned {spec}")
            skipped.append(f"{label}: installed version differs from pinned spec")
            continue
        tracked[s["key"]] = snap
        details.append(f"Tracked {s['key']}: {name}@{snap['version']} "
                       f"({len(snap['dependencies'])} dependencies"
                       f"{'' if snap['resolved'] else ', NOT resolved locally'})")
    return tracked, fails, warns, details, skipped


def build_baseline(config: dict):
    """Snapshot of the currently approved, pinned servers. Returns (baseline, skipped)."""
    tracked, _, _, _, skipped = evaluate(config)
    return ({"schema": SCHEMA, "approved_at": datetime.now().isoformat(timespec="seconds"),
             "approved_packages": sorted(approved_set(config)), "servers": tracked}, skipped)


def write_baseline(config: dict, baseline: dict) -> Path:
    path = baseline_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(baseline, indent=2, sort_keys=True), encoding="utf-8")
    return path


# --- comparing ---------------------------------------------------------------

def compare_server(key: str, cur: dict, base: dict):
    fails, warns = [], []
    pkg = cur["package"]
    if cur["version"] != base.get("version"):
        warns.append(f"{key}: version changed {base.get('version')} -> {cur['version']}")
    elif cur["integrity"] and base.get("integrity") and cur["integrity"] != base["integrity"]:
        fails.append(f"{key}: {pkg}@{cur['version']} integrity hash changed at the same version "
                     f"(possible tampered or republished package)")
    if (cur["command"], cur["args"]) != (base.get("command"), base.get("args")):
        warns.append(f"{key}: config entry changed: {base.get('command')} {base.get('args')} -> "
                     f"{cur['command']} {cur['args']}")

    if not cur["resolved"] and base.get("resolved"):
        warns.append(f"{key}: package no longer resolvable locally - dependency drift cannot be verified")
        return fails, warns
    if cur["resolved"] and not base.get("resolved"):
        warns.append(f"{key}: baseline has no dependency data - re-approve after review")
        return fails, warns

    cdeps, bdeps = cur["dependencies"], base.get("dependencies", {})
    for dk, d in sorted(cdeps.items()):
        hook = " [has an install script]" if d.get("install_script") else ""
        b = bdeps.get(dk)
        if b is None:
            warns.append(f"{key}: new dependency {dk}@{d['version']}{hook}")
        elif b.get("version") != d["version"]:
            warns.append(f"{key}: dependency {dk} changed {b.get('version')} -> {d['version']}{hook}")
        elif d["integrity"] and b.get("integrity") and d["integrity"] != b["integrity"]:
            warns.append(f"{key}: dependency {dk}@{d['version']} integrity hash changed at the same "
                         f"version (possible tampering){hook}")
    for dk in sorted(set(bdeps) - set(cdeps)):
        warns.append(f"{key}: dependency {dk} removed")
    if cur["install_script"] and not base.get("install_script"):
        warns.append(f"{key}: {pkg} now has an install script")
    return fails, warns


def run(config: dict) -> CheckResult:
    severity = config.get("checks", {}).get(CHECK_ID, {}).get("severity", "HIGH")
    tracked, fails, warns, details, _ = evaluate(config)

    path = baseline_path(config)
    if tracked and not path.is_file():
        warns.append("No MCP baseline yet - review the servers above, then run: python approve_mcp_baseline.py")
    elif path.is_file():
        baseline = _read_json(path)
        if not isinstance(baseline, dict) or "servers" not in baseline:
            warns.append(f"MCP baseline unreadable or invalid: {path}")
        else:
            bservers = baseline["servers"]
            for key, cur in tracked.items():
                if key not in bservers:
                    warns.append(f"{key}: server not in the approved baseline")
                    continue
                f, w = compare_server(key, cur, bservers[key])
                fails += f
                warns += w
            for key in sorted(set(bservers) - set(tracked)):
                warns.append(f"{key}: in baseline but no longer a tracked, approved, pinned server")

    if not (tracked or fails or warns):
        return CheckResult(check_id=CHECK_ID, status="PASS", severity=severity,
                           message="No npm-based MCP servers found to baseline", details=details)

    all_details = details + [f"⚠ {i}" for i in fails] + [f"  [WARN] {i}" for i in warns]
    if fails:
        return CheckResult(
            check_id=CHECK_ID, status="FAIL", severity=severity,
            message=f"{len(fails)} MCP package violation(s), {len(warns)} warning(s)",
            details=all_details,
            remediation=("1. Remove or fix the flagged MCP server entry (lookalike or tampered package)\n"
                         "2. Reinstall from the committed lockfile: npm ci\n"
                         "3. Do not run approve_mcp_baseline.py until you have reviewed the change"))
    if warns:
        return CheckResult(
            check_id=CHECK_ID, status="WARN", severity=severity,
            message=f"{len(warns)} MCP baseline warning(s)",
            details=all_details,
            remediation=("Review each change. If it is an intentional upgrade, review the diff and run: "
                         "python approve_mcp_baseline.py"))
    return CheckResult(
        check_id=CHECK_ID, status="PASS", severity=severity,
        message=f"MCP servers match the approved baseline ({len(tracked)} server(s))",
        details=details)
