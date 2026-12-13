"""Guard test: no module may start child processes except through process_utils.

A raw subprocess call opens a visible console window when the Shield runs under pythonw.exe.
"""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_PARTS = {"tests", "__pycache__", ".venv", "venv", "node_modules", ".git"}
RAW = {"run", "Popen", "call", "check_call", "check_output"}


def _python_files():
    for path in ROOT.rglob("*.py"):
        rel = path.relative_to(ROOT)
        if SKIP_PARTS & set(rel.parts) or rel.name == "process_utils.py":
            continue
        yield path


def _raw_calls(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            owner = node.func.value
            if isinstance(owner, ast.Name) and owner.id == "subprocess" and node.func.attr in RAW:
                yield node.lineno
            if isinstance(owner, ast.Name) and owner.id == "os" and node.func.attr == "system":
                yield node.lineno


def test_no_raw_subprocess_calls():
    offenders = [f"{p.relative_to(ROOT)}:{n}" for p in _python_files() for n in _raw_calls(p)]
    assert offenders == [], "use process_utils.run_hidden / popen_hidden instead: " + ", ".join(offenders)