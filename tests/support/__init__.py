"""What the tests share: where the project is, and how a check or the program itself is loaded. Each load is a fresh copy, so what one test file changes in it, another never sees."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load(path, name: str = ""):
    path = Path(path)
    spec = importlib.util.spec_from_file_location(name or path.stem.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_check(check_id: str):
    return load(ROOT / "checks" / f"check_{check_id}.py")


def load_app():
    """The window. It imports tkinter: call pytest.importorskip("tkinter") first."""
    return load(ROOT / "everydayai-shield.py")
