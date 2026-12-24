"""No class stores something under the name of one of its own methods: the method is then gone, and only for the object that did it."""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LEFT_OUT = {"_backup", "__pycache__", "venv", ".venv"}


def shadowed(source: str) -> list:
    out = []
    for cls in (n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.ClassDef)):
        methods = {f.name for f in cls.body if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and not f.decorator_list}
        for n in ast.walk(cls):
            if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Store) and isinstance(n.value, ast.Name) and n.value.id == "self" and n.attr in methods:
                out.append(f"{cls.name}.{n.attr} line {n.lineno}")
    return out


def test_it_is_found():
    assert shadowed("class A:\n def _review(self): pass\n def open(self):\n  self._review = 1\n  self.other = 2") == ["A._review line 4"]
    assert shadowed("class A:\n @property\n def x(self): pass\n def y(self):\n  self.z = self.y") == []


def test_no_class_of_shield_does_it():
    files = [p for p in ROOT.rglob("*.py") if not LEFT_OUT & set(p.relative_to(ROOT).parts)]
    assert len(files) > 100
    assert [f"{p.relative_to(ROOT)}: {s}" for p in files for s in shadowed(p.read_text(encoding="utf-8-sig"))] == []
