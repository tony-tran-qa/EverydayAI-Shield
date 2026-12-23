"""
Guard: no third-party antivirus product is named in this project's code, docs, tests or tracked config.

Why: the programs must not depend on, or advertise, a product the PC may not have. Anything specific to one PC (a process or extension
that this PC's security suite installs) belongs in the git-ignored per-PC file, config.local.json, where it is verified by path and
signer. The name is assembled below so this file does not contain it.
"""

from pathlib import Path

ROOT = Path(__file__).parent.parent
NAME = "mc" + "afee"
SKIP_DIRS = {"_backup", "_stage", "_stage_clone", "logs", "history", "baseline", ".git", "__pycache__", "eicar_testfiles", "node_modules"}
PER_PC_FILES = {"config.local.json"}                      # git-ignored, one PC's own exceptions
EXTENSIONS = {".py", ".md", ".json", ".bat", ".yml", ".yaml", ".toml", ".txt", ".cfg", ".ini", ".example"}


def project_files():
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in EXTENSIONS:
            continue
        rel = path.relative_to(ROOT)
        if SKIP_DIRS & set(rel.parts) or path.name in PER_PC_FILES or ".bak" in path.name:
            continue
        yield rel, path


def test_no_vendor_name_in_the_project():
    found = []
    for rel, path in project_files():
        try:
            text = path.read_text(encoding="utf-8", errors="ignore").lower()
        except OSError:
            continue
        if NAME in text:
            found.append(str(rel))
    assert not found, f"vendor name found in: {found}; move PC-specific exceptions to config.local.json"


def test_the_guard_looks_at_real_files():
    names = {rel.name for rel, _p in project_files()}
    assert "README.md" in names and "engine.py" in names
